#!/usr/bin/env node

/**
 * tmp0.cc CLI - Zero-Knowledge Encrypted File Sharing
 *
 * Features:
 * - Full E2EE encryption (Argon2id + AES-256-GCM)
 * - Pipe support (stdin/stdout)
 * - Signed download links
 * - Transparency log verification
 *
 * Usage:
 *   cat file.txt | tmp0 upload -e -p "password"
 *   tmp0 download <fileId> -p "password" > file.txt
 *   tmp0 verify <fileId>
 */

import { program } from 'commander';
import { readFileSync, writeFileSync, existsSync, unlinkSync } from 'fs';
import { tmpdir } from 'os';
import { basename, join, resolve } from 'path';
import crypto from 'crypto';

// Dynamic imports for ESM modules
let fetch, FormData, chalk, ora;

const VERSION = '1.0.0';
const DEFAULT_HOST = 'https://tmp0.cc';

// E2EE Constants (must match browser crypto.js)
const E2E_VERSION = Buffer.from([0x45, 0x32, 0x45, 0x01]); // "E2E\x01"
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const ARGON2_TIME_COST = 6;
const ARGON2_MEMORY_COST = 262144; // 256 MB
const ARGON2_PARALLELISM = 4;
const ARGON2_HASH_LENGTH = 32;

/**
 * Initialize ESM dependencies
 */
async function initDependencies() {
    const fetchModule = await import('node-fetch');
    fetch = fetchModule.default;
    const FormDataModule = await import('form-data');
    FormData = FormDataModule.default;
    const chalkModule = await import('chalk');
    chalk = chalkModule.default;
    const oraModule = await import('ora');
    ora = oraModule.default;
}

/**
 * Argon2id key derivation. There is no fallback to another function on purpose: the result
 * would carry the same header, but neither the website nor another machine could decrypt it.
 */
async function deriveKeyArgon2id(password, salt) {
    const argon2 = await import('argon2').catch((e) => {
        throw new Error(`The argon2 module is needed for encryption, run "npm install" first (${e.message})`);
    });
    return argon2.hash(password, {
        type: argon2.argon2id,
        salt: salt,
        timeCost: ARGON2_TIME_COST,
        memoryCost: ARGON2_MEMORY_COST,
        parallelism: ARGON2_PARALLELISM,
        hashLength: ARGON2_HASH_LENGTH,
        raw: true
    });
}

/**
 * Whether to encrypt before sending. A password alone is enough; asking for encryption
 * without one stops here, so that nothing is ever sent readable by mistake.
 */
function wantsEncryption(options) {
    if (!options.encrypt && options.password === undefined) return false;
    if (!options.password) {
        console.error(chalk.red('End-to-end encryption needs a password: -e -p "<password>". Nothing was uploaded.'));
        process.exit(1);
    }
    return true;
}

/**
 * AES-256-GCM encryption
 */
async function encryptAES256GCM(data, password, onProgress) {
    if (onProgress) onProgress('Generating encryption keys...');

    const salt = crypto.randomBytes(SALT_LENGTH);
    const iv = crypto.randomBytes(IV_LENGTH);
    const key = await deriveKeyArgon2id(password, salt);

    if (onProgress) onProgress('Encrypting data...');

    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    const authTag = cipher.getAuthTag();

    // Format: VERSION (4) + SALT (16) + IV (12) + CIPHERTEXT + AUTHTAG (16)
    const result = Buffer.concat([
        E2E_VERSION,
        salt,
        iv,
        encrypted,
        authTag
    ]);

    return result;
}

/**
 * AES-256-GCM decryption
 */
async function decryptAES256GCM(encryptedData, password, onProgress) {
    const data = Buffer.from(encryptedData);

    const headerLength = E2E_VERSION.length + SALT_LENGTH + IV_LENGTH;
    if (data.length < headerLength + 16) {
        throw new Error('Invalid encrypted file format');
    }

    let offset = 0;

    // Verify version
    const version = data.subarray(offset, offset + E2E_VERSION.length);
    offset += E2E_VERSION.length;

    if (!version.equals(E2E_VERSION)) {
        throw new Error('Unsupported encryption version');
    }

    const salt = data.subarray(offset, offset + SALT_LENGTH);
    offset += SALT_LENGTH;

    const iv = data.subarray(offset, offset + IV_LENGTH);
    offset += IV_LENGTH;

    // Last 16 bytes are the auth tag
    const ciphertextWithTag = data.subarray(offset);
    const ciphertext = ciphertextWithTag.subarray(0, -16);
    const authTag = ciphertextWithTag.subarray(-16);

    if (onProgress) onProgress('Deriving decryption key...');

    const key = await deriveKeyArgon2id(password, salt);

    if (onProgress) onProgress('Decrypting data...');

    try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(authTag);
        const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        return decrypted;
    } catch (e) {
        throw new Error('Decryption failed - incorrect password');
    }
}

/**
 * Check if data is E2EE encrypted
 */
function isE2EEncrypted(data) {
    if (data.length < E2E_VERSION.length) return false;
    return data.subarray(0, E2E_VERSION.length).equals(E2E_VERSION);
}

/** Where the ciphertext of a download is kept when it could not be decrypted. */
function keptCopyPaths(id) {
    return [resolve(`${id}.e2e`), join(tmpdir(), `${id}.e2e`)];
}

/**
 * Decrypts a download and hands it to write(). The server may have deleted its copy with this
 * download, so if anything fails the ciphertext is kept and the same command can be run again.
 */
async function decryptAndWrite(id, encrypted, password, spinner, write) {
    try {
        write(await decryptAES256GCM(encrypted, password, (msg) => {
            spinner.text = msg;
        }));
    } catch (error) {
        const kept = keptCopyPaths(id).find((path) => {
            try {
                writeFileSync(path, encrypted, { mode: 0o600 });
                return true;
            } catch {
                return false;
            }
        });
        throw new Error(error.message + (kept
            ? `\nThe encrypted data is kept in ${kept}. Run the same command again to retry without a new download.`
            : '\nThe encrypted data could not be saved.'));
    }
    keptCopyPaths(id).filter(existsSync).forEach((path) => unlinkSync(path));
}

/** Stops before the download: fetching without the password can use up the only copy there is. */
function requireDecryptionPassword(options) {
    if (!options.password) {
        throw new Error('This is end-to-end encrypted. Use -p "<password>" to decrypt it. Nothing was downloaded.');
    }
}

/**
 * Generate crypto badge/manifest for a file
 */
function generateCryptoBadge(fileData, isEncrypted, password = null) {
    const badge = {
        version: '1.0',
        timestamp: new Date().toISOString(),
        encryption: {
            enabled: isEncrypted,
            algorithm: isEncrypted ? 'AES-256-GCM' : null,
            keyDerivation: isEncrypted ? 'Argon2id' : null,
            parameters: isEncrypted ? {
                timeCost: ARGON2_TIME_COST,
                memoryCost: `${ARGON2_MEMORY_COST / 1024} MB`,
                parallelism: ARGON2_PARALLELISM,
                hashLength: ARGON2_HASH_LENGTH
            } : null
        },
        integrity: {
            algorithm: 'SHA-256',
            hash: crypto.createHash('sha256').update(fileData).digest('hex')
        },
        size: {
            bytes: fileData.length,
            formatted: formatBytes(fileData.length)
        }
    };

    return badge;
}

/**
 * Read from stdin
 */
async function readStdin() {
    return new Promise((resolve, reject) => {
        const chunks = [];
        process.stdin.on('data', chunk => chunks.push(chunk));
        process.stdin.on('end', () => resolve(Buffer.concat(chunks)));
        process.stdin.on('error', reject);

        // Set a timeout for stdin
        setTimeout(() => {
            if (chunks.length === 0 && process.stdin.isTTY) {
                reject(new Error('No input provided via stdin'));
            }
        }, 100);
    });
}

/**
 * Format bytes to human readable
 */
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Upload command
 */
/**
 * Sends a file through the chunked upload API. Cloudflare in front of tmp0.cc refuses any
 * request over 100 MB, so the file goes in chunks of the size the server names (50 MB).
 */
async function uploadInChunks(host, data, fileName, fields, onProgress) {
    const call = async (path, init) => {
        const response = await fetch(`${host}/api/v2/upload${path}`, init);
        const body = await response.json().catch(() => ({}));
        if (!response.ok || body.success === false) {
            const error = new Error(body.error || `HTTP ${response.status}`);
            error.retry = response.status >= 500 || response.status === 429;
            throw error;
        }
        return body;
    };
    const post = (path, params) => call(path, { method: 'POST', body: new URLSearchParams(params) });

    const { uploadId, chunkSize, totalChunks } = await post('/init', { fileName, fileSize: String(data.length) });
    try {
        for (let i = 0; i < totalChunks; i++) {
            onProgress(`Uploading chunk ${i + 1} of ${totalChunks}...`);
            for (let attempt = 1; ; attempt++) {
                const form = new FormData();
                form.append('uploadId', uploadId);
                form.append('chunkIndex', String(i));
                form.append('chunk', data.subarray(i * chunkSize, (i + 1) * chunkSize), {
                    filename: 'chunk',
                    contentType: 'application/octet-stream'
                });
                try {
                    await call('/chunk', { method: 'POST', body: form, headers: form.getHeaders() });
                    break;
                } catch (error) {
                    // A chunk may be sent again; network errors carry no status and are retried too
                    if (attempt >= 3 || error.retry === false) throw error;
                    await new Promise((resolve) => setTimeout(resolve, attempt * 2000));
                }
            }
        }
        onProgress('Storing...');
        return await post('/complete', { uploadId, ...fields });
    } catch (error) {
        // Frees the upload at once instead of after 60 minutes
        await fetch(`${host}/api/v2/upload/${uploadId}`, { method: 'DELETE' }).catch(() => {});
        throw new Error(`Upload failed: ${error.message}`);
    }
}

async function uploadCommand(filePathOrStdin, options) {
    const encrypt = wantsEncryption(options);
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Preparing upload...').start();

    try {
        let fileData;
        let fileName;

        // Check if reading from stdin (pipe)
        if (!filePathOrStdin || filePathOrStdin === '-') {
            spinner.text = 'Reading from stdin...';
            fileData = await readStdin();
            fileName = options.name || `stdin-${Date.now()}.txt`;
        } else {
            // Read from file
            if (!existsSync(filePathOrStdin)) {
                throw new Error(`File not found: ${filePathOrStdin}`);
            }
            fileData = readFileSync(filePathOrStdin);
            fileName = basename(filePathOrStdin);
        }

        // Generate crypto badge before encryption
        const originalBadge = generateCryptoBadge(fileData, false);

        let uploadData = fileData;
        let isEncrypted = false;

        if (encrypt) {
            spinner.text = 'Encrypting with Argon2id + AES-256-GCM...';
            uploadData = await encryptAES256GCM(fileData, options.password, (msg) => {
                spinner.text = msg;
            });
            isEncrypted = true;
        }

        // Generate badge for encrypted data
        const uploadBadge = generateCryptoBadge(uploadData, isEncrypted);

        spinner.text = 'Uploading to tmp0.cc...';

        const fields = {};
        if (options.expires) {
            fields.expires = options.expires;
        }
        if (options.maxDownloads) {
            fields.maxDownloads = options.maxDownloads.toString();
        }
        if (options.note) {
            fields.note = options.note;
        }
        if (options.burn) {
            fields.burnAfterReading = 'true';
        }
        if (isEncrypted) {
            fields.clientEncrypted = 'true';
        }

        const result = await uploadInChunks(host, uploadData, fileName, fields, (msg) => {
            spinner.text = msg;
        });

        spinner.succeed('Upload successful!');

        // Output result
        if (options.json) {
            console.log(JSON.stringify({
                ...result,
                cryptoBadge: uploadBadge,
                originalBadge: isEncrypted ? originalBadge : undefined
            }, null, 2));
        } else {
            console.log('');
            console.log(chalk.green('File uploaded successfully!'));
            console.log('');
            console.log(chalk.bold('File ID:      ') + result.fileId);
            console.log(chalk.bold('Download URL: ') + result.fullUrl);
            console.log(chalk.bold('Delete Token: ') + result.deleteToken);
            if (isEncrypted) {
                console.log(chalk.bold('Encryption:   ') + chalk.cyan('E2EE (Argon2id + AES-256-GCM)'));
            }
            console.log('');
            console.log(chalk.dim('Crypto Badge:'));
            console.log(chalk.dim(`  Algorithm:  ${uploadBadge.encryption.enabled ? 'AES-256-GCM' : 'None (server-encrypted at rest)'}`));
            console.log(chalk.dim(`  SHA-256:    ${uploadBadge.integrity.hash.substring(0, 16)}...`));
            console.log(chalk.dim(`  Size:       ${uploadBadge.size.formatted}`));
        }

    } catch (error) {
        spinner.fail('Upload failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Download command
 */
async function downloadCommand(fileId, options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Fetching file info...').start();
    const write = (data) => {
        if (options.output) {
            writeFileSync(options.output, data);
        }
        spinner.succeed('Download complete!');
        if (options.output) {
            console.log(chalk.green(`Saved to: ${options.output}`));
        } else {
            // Write to stdout (for piping)
            process.stdout.write(data);
        }
    };

    try {
        const kept = keptCopyPaths(fileId).find(existsSync);
        if (kept) {
            requireDecryptionPassword(options);
            await decryptAndWrite(fileId, readFileSync(kept), options.password, spinner, write);
            return;
        }

        // Get file info
        const infoResponse = await fetch(`${host}/api/file/${fileId}/info`);
        if (!infoResponse.ok) {
            throw new Error('File not found or expired');
        }
        const info = await infoResponse.json();
        if (info.clientEncrypted) requireDecryptionPassword(options);

        spinner.text = 'Downloading...';

        // Download file
        const downloadResponse = await fetch(`${host}/api/file/${fileId}/download`, {
            method: 'POST',
            body: new URLSearchParams({ password: options.serverPassword || '' })
        });

        if (!downloadResponse.ok) {
            const error = await downloadResponse.text();
            throw new Error(`Download failed: ${error}`);
        }

        const fileData = Buffer.from(await downloadResponse.arrayBuffer());

        if (info.clientEncrypted) {
            await decryptAndWrite(fileId, fileData, options.password, spinner, write);
        } else {
            write(fileData);
        }

    } catch (error) {
        spinner.fail('Download failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Info command - get file metadata and crypto badge
 */
async function infoCommand(fileId, options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Fetching file info...').start();

    try {
        // Get file info
        const infoResponse = await fetch(`${host}/api/file/${fileId}/info`);
        if (!infoResponse.ok) {
            throw new Error('File not found or expired');
        }
        const info = await infoResponse.json();
        // The server answers 200 for a missing file as well
        if (!info.available) {
            throw new Error(info.message || 'File not found or expired');
        }

        // Get crypto manifest
        const manifestResponse = await fetch(`${host}/api/v1/crypto/manifest/${fileId}`);
        let manifest = null;
        if (manifestResponse.ok) {
            manifest = await manifestResponse.json();
        }

        // Get transparency log entry
        const logResponse = await fetch(`${host}/api/v1/transparency/log/${fileId}`);
        let logEntry = null;
        if (logResponse.ok) {
            logEntry = await logResponse.json();
        }

        spinner.succeed('Info retrieved!');

        if (options.json) {
            console.log(JSON.stringify({ info, manifest, transparencyLog: logEntry }, null, 2));
        } else {
            console.log('');
            console.log(chalk.bold.underline('File Information'));
            console.log('');
            console.log(chalk.bold('File ID:       ') + fileId);
            console.log(chalk.bold('Filename:      ') + info.fileName);
            console.log(chalk.bold('Size:          ') + formatBytes(info.fileSize));
            console.log(chalk.bold('Content Type:  ') + info.contentType);
            console.log(chalk.bold('Uploaded:      ') + (manifest?.metadata?.uploadedAt || 'N/A'));
            console.log(chalk.bold('Expires:       ') + info.expiresAt);
            console.log(chalk.bold('Downloads:     ') + `${info.downloadCount}${info.maxDownloads ? '/' + info.maxDownloads : ''}`);

            console.log('');
            console.log(chalk.bold.underline('Security'));
            console.log('');
            console.log(chalk.bold('E2EE:          ') + (info.clientEncrypted ? chalk.green('Yes') : chalk.yellow('No (server-encrypted)')));
            console.log(chalk.bold('Password:      ') + (info.passwordRequired ? chalk.green('Yes') : 'No'));
            console.log(chalk.bold('Burn on Read:  ') + (info.burnAfterReading ? chalk.red('Yes') : 'No'));

            if (manifest) {
                console.log('');
                console.log(chalk.bold.underline('Crypto Manifest'));
                console.log('');
                console.log(chalk.bold('Algorithm:     ') + (manifest.encryption?.algorithm || 'Server AES-256-GCM'));
                console.log(chalk.bold('Key Derivation:') + (manifest.encryption?.keyDerivation || 'N/A'));
                console.log(chalk.bold('Hash (SHA-256):') + manifest.integrity?.hash?.substring(0, 32) + '...');
            }

            if (logEntry) {
                console.log('');
                console.log(chalk.bold.underline('Transparency Log'));
                console.log('');
                console.log(chalk.bold('Log ID:        ') + logEntry.logId);
                console.log(chalk.bold('Merkle Root:   ') + logEntry.merkleRoot?.substring(0, 32) + '...');
                console.log(chalk.bold('Timestamp:     ') + logEntry.timestamp);
                console.log(chalk.bold('Signature:     ') + logEntry.signature?.substring(0, 32) + '...');
            }
        }

    } catch (error) {
        spinner.fail('Info fetch failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Verify command - verify transparency log
 */
async function verifyCommand(fileId, options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Verifying transparency log...').start();

    try {
        // Get transparency log verification
        const response = await fetch(`${host}/api/v1/transparency/verify/${fileId}`);
        if (!response.ok) {
            throw new Error('Verification failed or file not found');
        }
        const result = await response.json();

        if (result.valid) {
            spinner.succeed('Verification successful!');
            console.log('');
            console.log(chalk.green.bold('File integrity verified!'));
            console.log('');
            console.log(chalk.dim('Log ID:      ') + result.logId);
            console.log(chalk.dim('Merkle Root: ') + result.merkleRoot);
            console.log(chalk.dim('Timestamp:   ') + result.timestamp);
            console.log(chalk.dim('Signature:   ') + chalk.green('Valid'));
        } else {
            spinner.fail('Verification failed!');
            console.log('');
            console.log(chalk.red.bold('Integrity check failed!'));
            console.log(chalk.red('Reason: ' + result.message));
        }

        if (options.json) {
            console.log(JSON.stringify(result, null, 2));
        }

    } catch (error) {
        spinner.fail('Verification failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Delete command
 */
async function deleteCommand(id, deleteToken, options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Deleting...').start();

    try {
        // File and paste IDs look the same. Asking first keeps a paste from counting as a failed file deletion.
        const infoResponse = await fetch(`${host}/api/snippet/${id}/info`);
        const info = await infoResponse.json().catch(() => ({}));
        if (!infoResponse.ok) {
            throw new Error(info.error || 'Invalid ID');
        }
        const type = info.available ? 'snippet' : 'file';

        const response = await fetch(`${host}/api/${type}/${id}?${new URLSearchParams({ token: deleteToken })}`, {
            method: 'DELETE'
        });

        if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            throw new Error(body.error || 'Invalid delete token, or nothing found under this ID');
        }

        spinner.succeed(info.available ? 'Paste deleted successfully!' : 'File deleted successfully!');

    } catch (error) {
        spinner.fail('Delete failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Sign command - the server creates the link, because only it has the signing key
 */
async function signCommand(fileIdOrUrl, options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Creating signed link...').start();

    try {
        const ttl = options.ttl === undefined ? undefined : Number(options.ttl);
        if (ttl !== undefined && !Number.isInteger(ttl)) {
            throw new Error('--ttl must be a whole number of seconds');
        }
        const fileId = fileIdOrUrl.split(/[?#]/)[0].split('/').filter(Boolean).pop();

        const response = await fetch(`${host}/api/v1/signed/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ fileId, ttl })
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(body.error || 'File not found or expired');
        }

        spinner.succeed('Signed link created!');
        console.log(body.signedUrl);

    } catch (error) {
        spinner.fail('Signing failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Manifest command - get public crypto manifest
 */
async function manifestCommand(options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Fetching crypto manifest...').start();

    try {
        const response = await fetch(`${host}/api/v1/crypto/manifest`);
        if (!response.ok) {
            throw new Error('Failed to fetch manifest');
        }
        const manifest = await response.json();

        spinner.succeed('Crypto manifest retrieved!');

        if (options.json) {
            console.log(JSON.stringify(manifest, null, 2));
        } else {
            console.log('');
            console.log(chalk.bold.underline('tmp0.cc Crypto Manifest'));
            console.log('');
            console.log(chalk.bold('Version:           ') + manifest.version);
            console.log('');
            console.log(chalk.bold.underline('E2EE (Client-Side)'));
            console.log(chalk.dim('Algorithm:         ') + manifest.e2ee.algorithm);
            console.log(chalk.dim('Key Derivation:    ') + manifest.e2ee.keyDerivation);
            console.log(chalk.dim('Time Cost:         ') + manifest.e2ee.parameters.timeCost + ' iterations');
            console.log(chalk.dim('Memory Cost:       ') + manifest.e2ee.parameters.memoryCost);
            console.log(chalk.dim('Parallelism:       ') + manifest.e2ee.parameters.parallelism);
            console.log('');
            console.log(chalk.bold.underline('At-Rest Encryption'));
            console.log(chalk.dim('Algorithm:         ') + manifest.atRest.algorithm);
            console.log(chalk.dim('Key Length:        ') + manifest.atRest.keyLength);
            console.log('');
            console.log(chalk.bold.underline('Transparency'));
            console.log(chalk.dim('Log Enabled:       ') + (manifest.transparency.enabled ? chalk.green('Yes') : 'No'));
            console.log(chalk.dim('Hash Algorithm:    ') + manifest.transparency.hashAlgorithm);
            console.log(chalk.dim('Signing:           ') + manifest.transparency.signing);
        }

    } catch (error) {
        spinner.fail('Manifest fetch failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Paste upload command (formerly: snippet)
 */
async function pasteCommand(contentOrFile, options) {
    const encrypt = wantsEncryption(options);
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Preparing paste...').start();

    try {
        let content;

        // Check if reading from stdin (pipe)
        if (!contentOrFile || contentOrFile === '-') {
            spinner.text = 'Reading from stdin...';
            const buffer = await readStdin();
            content = buffer.toString('utf-8');
        } else if (existsSync(contentOrFile)) {
            // Read from file
            content = readFileSync(contentOrFile, 'utf-8');
        } else {
            // Treat as direct content
            content = contentOrFile;
        }

        let uploadContent = content;
        let isEncrypted = false;

        if (encrypt) {
            spinner.text = 'Encrypting paste with Argon2id + AES-256-GCM...';
            const encrypted = await encryptAES256GCM(Buffer.from(content, 'utf-8'), options.password, (msg) => {
                spinner.text = msg;
            });
            uploadContent = encrypted.toString('base64');
            isEncrypted = true;
        }

        spinner.text = 'Uploading paste...';

        // Build URL with query params
        const params = new URLSearchParams();
        if (options.language) params.append('language', options.language);
        if (options.expires) params.append('expires', options.expires);
        if (options.title) params.append('title', options.title);
        if (options.maxDownloads) params.append('maxDownloads', options.maxDownloads);
        if (options.burn) params.append('burnAfterReading', 'true');
        if (isEncrypted) params.append('clientEncrypted', 'true');
        if (!options.language) params.append('autoDetect', 'true');

        const url = `${host}/api/snippet/create?${params.toString()}`;

        const response = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain' },
            body: uploadContent
        });

        if (!response.ok) {
            const error = await response.text();
            throw new Error(`Upload failed: ${error}`);
        }

        const result = await response.json();

        spinner.succeed('Paste uploaded successfully!');

        if (options.json) {
            console.log(JSON.stringify(result, null, 2));
        } else {
            console.log('');
            console.log(chalk.green('Paste uploaded successfully!'));
            console.log('');
            console.log(chalk.bold('Paste ID:     ') + result.snippetId);
            console.log(chalk.bold('URL:          ') + result.fullUrl);
            console.log(chalk.bold('Raw URL:      ') + result.rawUrl);
            console.log(chalk.bold('Delete Token: ') + result.deleteToken);
            console.log(chalk.bold('Language:     ') + result.language);
            if (isEncrypted) {
                console.log(chalk.bold('Encryption:   ') + chalk.cyan('E2EE (Argon2id + AES-256-GCM)'));
            }
        }

    } catch (error) {
        spinner.fail('Paste upload failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

/**
 * Paste download command (formerly: snippet-get)
 */
async function pasteGetCommand(pasteId, options) {
    const host = options.host || DEFAULT_HOST;
    const spinner = ora('Fetching paste...').start();
    const write = (data) => {
        const content = data.toString('utf-8');
        if (options.output) {
            writeFileSync(options.output, content);
        }
        spinner.succeed('Paste retrieved!');
        if (options.output) {
            console.log(chalk.green(`Saved to: ${options.output}`));
        } else {
            // Write to stdout
            console.log(content);
        }
    };

    try {
        const kept = keptCopyPaths(pasteId).find(existsSync);
        if (kept) {
            requireDecryptionPassword(options);
            await decryptAndWrite(pasteId, readFileSync(kept), options.password, spinner, write);
            return;
        }

        const infoResponse = await fetch(`${host}/api/snippet/${pasteId}/info`);
        if (!infoResponse.ok) {
            throw new Error('Paste not found or expired');
        }
        const info = await infoResponse.json();
        if (info.clientEncrypted) requireDecryptionPassword(options);

        // Get raw content
        const params = new URLSearchParams();
        if (options.serverPassword) params.append('password', options.serverPassword);

        const response = await fetch(`${host}/api/snippet/${pasteId}/raw?${params.toString()}`);

        if (!response.ok) {
            throw new Error('Paste not found or expired');
        }

        const content = await response.text();

        // Encrypted pastes are sent as base64
        const encryptedData = Buffer.from(content, 'base64');
        if (options.password && isE2EEncrypted(encryptedData)) {
            await decryptAndWrite(pasteId, encryptedData, options.password, spinner, write);
        } else {
            write(content);
        }

    } catch (error) {
        spinner.fail('Paste fetch failed');
        console.error(chalk.red(error.message));
        process.exit(1);
    }
}

// Main CLI setup
async function main() {
    await initDependencies();

    program
        .name('tmp0')
        .description('CLI for tmp0.cc - Zero-knowledge encrypted file sharing')
        .version(VERSION);

    // Upload command
    program
        .command('upload [file]')
        .alias('up')
        .description('Upload a file (or pipe from stdin)')
        .option('-e, --encrypt', 'Encrypt end-to-end before upload (needs -p)')
        .option('-p, --password <password>', 'Password for E2EE encryption (turns on -e)')
        .option('-n, --name <filename>', 'Filename for stdin input')
        .option('-x, --expires <duration>', 'Expiration time (e.g., 1h, 7d, 30d)')
        .option('-m, --max-downloads <number>', 'Maximum download count')
        .option('--note <text>', 'Add a note to the file')
        .option('-b, --burn', 'Delete after first download')
        .option('--host <url>', 'Custom host URL')
        .option('-j, --json', 'Output as JSON')
        .action(uploadCommand);

    // Download command
    program
        .command('download <fileId>')
        .alias('dl')
        .description('Download a file (outputs to stdout by default)')
        .option('-p, --password <password>', 'E2EE decryption password')
        .option('-s, --server-password <password>', 'Server-side password')
        .option('-o, --output <file>', 'Output file path')
        .option('--host <url>', 'Custom host URL')
        .action(downloadCommand);

    // Paste upload command (alias: snippet for backward compat)
    program
        .command('paste [content]')
        .alias('snippet')
        .description('Upload a code/text paste (or pipe from stdin)')
        .option('-e, --encrypt', 'Encrypt end-to-end before upload (needs -p)')
        .option('-p, --password <password>', 'Password for E2EE encryption (turns on -e)')
        .option('-l, --language <lang>', 'Programming language (auto-detected if not set)')
        .option('-t, --title <title>', 'Paste title')
        .option('-x, --expires <duration>', 'Expiration time (e.g., 1h, 7d, 30d)')
        .option('-m, --max-downloads <number>', 'Maximum view count')
        .option('-b, --burn', 'Delete after first view')
        .option('--host <url>', 'Custom host URL')
        .option('-j, --json', 'Output as JSON')
        .action(pasteCommand);

    // Paste get command (aliases: snippet-get, get for backward compat)
    program
        .command('paste-get <pasteId>')
        .aliases(['snippet-get', 'get'])
        .description('Get a paste (outputs to stdout)')
        .option('-p, --password <password>', 'E2EE decryption password')
        .option('-s, --server-password <password>', 'Server-side password')
        .option('-o, --output <file>', 'Output file path')
        .option('--host <url>', 'Custom host URL')
        .action(pasteGetCommand);

    // Info command
    program
        .command('info <fileId>')
        .description('Get file info and crypto badge')
        .option('--host <url>', 'Custom host URL')
        .option('-j, --json', 'Output as JSON')
        .action(infoCommand);

    // Verify command
    program
        .command('verify <fileId>')
        .description('Verify file in transparency log')
        .option('--host <url>', 'Custom host URL')
        .option('-j, --json', 'Output as JSON')
        .action(verifyCommand);

    // Delete command
    program
        .command('delete <id> <deleteToken>')
        .alias('rm')
        .description('Delete a file or paste')
        .option('--host <url>', 'Custom host URL')
        .action(deleteCommand);

    // Sign URL command
    program
        .command('sign <fileIdOrUrl>')
        .description('Create a signed download link that expires')
        .option('-t, --ttl <seconds>', 'Time to live in seconds, at most 7 days (default: 1 hour)')
        .option('--host <url>', 'Custom host URL')
        .action(signCommand);

    // Manifest command
    program
        .command('manifest')
        .description('Get public crypto manifest')
        .option('--host <url>', 'Custom host URL')
        .option('-j, --json', 'Output as JSON')
        .action(manifestCommand);

    program.parse();
}

main().catch(console.error);
