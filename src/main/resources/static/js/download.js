document.addEventListener('DOMContentLoaded', function() {
    const downloadBtn = document.getElementById('downloadBtn');
    const downloadBtnDirect = document.getElementById('downloadBtnDirect');
    const passwordInput = document.getElementById('password');
    const errorMessage = document.getElementById('errorMessage');
    const progressBox = document.getElementById('downloadProgress');
    const progressStatus = document.getElementById('downloadProgressStatus');
    const progressText = document.getElementById('downloadProgressText');
    const progressFill = document.getElementById('downloadProgressFill');
    const progressBytes = document.getElementById('downloadProgressBytes');
    const progressSpeed = document.getElementById('downloadProgressSpeed');

    const buttons = [downloadBtn, downloadBtnDirect].filter(Boolean);
    const idleLabels = new Map(buttons.map(btn => [btn, btn.innerHTML]));

    // The file is fetched into the page and only handed to the browser once complete, so the
    // browser's own download UI shows nothing until the very end. The progress bar is the only
    // sign that a download is running, and this flag keeps further clicks from starting more
    // parallel downloads of the same file (each of which also counts as a download).
    let busy = false;
    let fileGone = false;

    document.addEventListener('click', (e) => {
        const tag = e.target.tagName.toLowerCase();
        const isInteractive = ['button', 'a', 'input'].includes(tag) || e.target.closest('button, a, input');
        if (!isInteractive) {
            const effect = document.createElement('div');
            effect.className = 'click-effect';
            effect.style.left = e.clientX + 'px';
            effect.style.top = e.clientY + 'px';
            effect.style.backgroundColor = 'rgba(255,255,255,0.3)';
            document.body.appendChild(effect);
            setTimeout(() => effect.remove(), 400);
        }
    });

    // A file that is deleted after the first download, or has a limit of them: fetching it a
    // second time may find it gone.
    const downloadsLimited = (typeof burnAfterReading !== 'undefined' && burnAfterReading)
        || (typeof maxDownloads !== 'undefined' && maxDownloads !== null);

    // Set while the page holds such a file fetched but not yet decrypted, after a mistyped
    // password for instance: this copy may be the only one the recipient will ever get.
    let onlyCopyHere = false;

    // Leaving the page drops a download that has not reached the browser's downloads yet.
    window.addEventListener('beforeunload', (e) => {
        if (busy || onlyCopyHere) {
            e.preventDefault();
            e.returnValue = '';
        }
    });

    if (downloadBtnDirect) {
        downloadBtnDirect.addEventListener('click', () => downloadFile(''));
    }

    if (downloadBtn) {
        downloadBtn.addEventListener('click', () => {
            const password = passwordInput.value;
            if (!password) {
                showError('Enter password');
                return;
            }
            downloadFile(password);
        });

        passwordInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') downloadBtn.click();
        });
    }

    async function downloadFile(password) {
        if (busy) return;
        setBusy(true);
        hideError();

        try {
            if (typeof isClientEncrypted !== 'undefined' && isClientEncrypted) {
                await downloadAndDecrypt(password);
            } else {
                await downloadPlain(password);
            }
        } finally {
            setBusy(false);
        }
    }

    async function downloadPlain(password) {
        const formData = new FormData();
        if (password) formData.append('password', password);

        try {
            resetProgress();
            showStatus('Downloading...');

            const response = await fetch(`/api/file/${fileId}/download`, {
                method: 'POST',
                body: formData
            });

            if (response.ok) {
                const chunks = await readWithProgress(response);
                const blob = new Blob(chunks, { type: response.headers.get('Content-Type') || '' });
                triggerDownloadBlob(blob, downloadName());
                showComplete();
            } else if (response.status === 410) {
                const data = await response.json();
                showError(data.error || 'File has been deleted.');
                disableInputs();
            } else if (response.status === 401) {
                const data = await response.json();
                let errorMsg = data.error || 'Invalid password';
                if (data.remainingAttempts !== undefined) {
                    errorMsg += ` (${data.remainingAttempts} attempts remaining)`;
                }
                if (data.warning) {
                    errorMsg = data.warning;
                }
                showError(errorMsg);
            } else {
                const data = await response.json().catch(() => ({}));
                showError(data.error || 'Download failed');
            }
        } catch (err) {
            showError('Download failed');
        }
    }

    // The ciphertext of an E2E file, fetched once per page. Every fetch counts as a download on
    // the server, so a retry after a mistyped password must decrypt this copy again rather than
    // fetch anew: with burn-after-reading or maxDownloads=1 the second fetch finds the file gone.
    let encryptedDownload = null;

    async function downloadAndDecrypt(password) {
        try {
            if (!encryptedDownload) {
                resetProgress();
                showStatus('Downloading encrypted file...');

                const response = await fetch(`/api/file/${fileId}/download`, {
                    method: 'POST',
                    body: new FormData()
                });

                if (!response.ok) {
                    const data = await response.json().catch(() => ({}));
                    showError(data.error || 'Download failed');
                    return;
                }

                const buffer = concatChunks(await readWithProgress(response));

                if (!E2ECrypto.isEncrypted(buffer)) {
                    showError('File format error');
                    return;
                }

                let filename = downloadName();
                if (filename.endsWith('.e2e')) {
                    filename = filename.slice(0, -4);
                }

                encryptedDownload = { buffer, filename };
                onlyCopyHere = downloadsLimited;
            }

            showStatus('Decrypting file...');

            try {
                const decryptedBuffer = await E2ECrypto.decrypt(encryptedDownload.buffer, password, (status) => {
                    showStatus(status);
                });

                const decryptedBlob = new Blob([decryptedBuffer]);
                triggerDownloadBlob(decryptedBlob, encryptedDownload.filename);
                onlyCopyHere = false;
                showComplete();

            } catch (decryptError) {
                const stay = onlyCopyHere
                    ? ' Keep this page open: the file is already loaded here and may not be available a second time.'
                    : '';
                // Only a failed AES-GCM check means a wrong password; anything else (say the
                // browser could not allocate Argon2's 256 MB) gets its own message. Nothing is
                // reported to the server: it cannot verify a browser-side check, so wrong
                // passwords on E2E files only warn and never delete the file.
                if (decryptError.wrongPassword) {
                    showError('Decryption failed - incorrect password. Please try again.' + stay);
                } else {
                    showError(`Decryption failed: ${decryptError.message}` + (stay ? '.' + stay : ''));
                }
            }

        } catch (err) {
            showError('Download failed');
        }
    }

    // Reads the body chunk by chunk so the progress bar can follow it. Content-Length is absent
    // when the server compressed the response; the file size known to the page stands in then.
    async function readWithProgress(response) {
        const total = Number(response.headers.get('Content-Length')) || fileSize || 0;
        const reader = response.body.getReader();
        const chunks = [];
        const startTime = performance.now();
        let loaded = 0;
        let lastPaint = 0;

        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
            loaded += value.byteLength;

            // Chunks arrive hundreds of times a second on a fast line; repaint at most every 100 ms
            const now = performance.now();
            if (now - lastPaint >= 100) {
                lastPaint = now;
                updateProgress(loaded, total, (now - startTime) / 1000);
            }
        }
        updateProgress(loaded, total, (performance.now() - startTime) / 1000);
        return chunks;
    }

    function concatChunks(chunks) {
        const out = new Uint8Array(chunks.reduce((n, chunk) => n + chunk.byteLength, 0));
        let offset = 0;
        for (const chunk of chunks) {
            out.set(chunk, offset);
            offset += chunk.byteLength;
        }
        return out.buffer;
    }

    // The name as the page knows it. The Content-Disposition header carries it too, but as an
    // ASCII fallback plus an encoded UTF-8 form, which is meant for clients that have nothing else.
    function downloadName() {
        return (typeof fileName === 'string' && fileName) ? fileName : 'download';
    }

    function triggerDownloadBlob(blob, filename) {
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        a.remove();

        // Run integrity verification in background (non-blocking)
        verifyFileIntegrity(blob);
    }

    async function verifyFileIntegrity(blob) {
        const container = document.getElementById('integrityResult');
        if (!container) return;

        // Get the stored hash from the page data attribute
        const hashEl = document.querySelector('.hash-copy-trigger');
        const storedHash = hashEl ? hashEl.dataset.hash : null;
        if (!storedHash) return;

        container.classList.remove('hidden');
        const icon = document.getElementById('integrityIcon');
        const text = document.getElementById('integrityText');
        icon.className = 'fa-solid fa-spinner fa-spin text-[10px] text-white/30';
        text.textContent = 'Verifying file integrity...';
        text.className = 'text-[10px] text-white/40';

        try {
            const buffer = await blob.arrayBuffer();
            const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
            const hashArray = Array.from(new Uint8Array(hashBuffer));
            const computedHash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');

            if (computedHash === storedHash.toLowerCase()) {
                icon.className = 'fa-solid fa-circle-check text-[10px] text-emerald-400';
                text.textContent = 'File integrity verified — SHA-256 matches';
                text.className = 'text-[10px] text-emerald-400/70';
            } else {
                icon.className = 'fa-solid fa-circle-xmark text-[10px] text-red-400';
                text.textContent = 'Integrity mismatch — file may be corrupted';
                text.className = 'text-[10px] text-red-400/70';
            }
        } catch (e) {
            icon.className = 'fa-solid fa-circle-minus text-[10px] text-white/30';
            text.textContent = 'Could not verify integrity';
            text.className = 'text-[10px] text-white/30';
        }
    }

    function setBusy(on) {
        busy = on;
        for (const btn of buttons) {
            btn.disabled = on || fileGone;
            if (!on) {
                btn.innerHTML = idleLabels.get(btn);
            } else if (btn === downloadBtnDirect) {
                btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin mr-2"></i>Downloading...';
            } else {
                btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
            }
        }
    }

    function resetProgress() {
        progressFill.style.width = '0%';
        progressText.textContent = '';
        progressBytes.textContent = '';
        progressSpeed.textContent = '';
    }

    function updateProgress(loaded, total, elapsedSeconds) {
        const speed = elapsedSeconds > 0 ? loaded / elapsedSeconds : 0;
        const stats = speed > 0 ? [formatBytes(speed) + '/s'] : [];

        if (total > 0) {
            const percent = Math.min(100, Math.round(loaded / total * 100));
            progressFill.style.width = percent + '%';
            progressText.textContent = percent + '%';
            progressBytes.textContent = `${formatBytes(loaded)} / ${formatBytes(total)}`;
            if (speed > 0 && loaded < total) stats.push(formatEta((total - loaded) / speed));
        } else {
            progressBytes.textContent = formatBytes(loaded);
        }
        progressSpeed.textContent = stats.join(' · ');
    }

    function formatBytes(bytes) {
        if (bytes < 1) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function formatEta(seconds) {
        if (seconds < 60) return `${Math.ceil(seconds)}s left`;
        if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${Math.floor(seconds % 60)}s left`;
        return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m left`;
    }

    function showError(message) {
        hideStatus();
        if (errorMessage) {
            errorMessage.textContent = message;
            errorMessage.classList.remove('hidden');
        }
    }

    function hideError() {
        if (errorMessage) {
            errorMessage.classList.add('hidden');
        }
    }

    function showStatus(message) {
        hideError();
        progressStatus.textContent = message;
        progressBox.classList.remove('hidden');
    }

    function showComplete() {
        progressFill.style.width = '100%';
        progressStatus.textContent = 'Download complete';
    }

    function hideStatus() {
        progressBox.classList.add('hidden');
    }

    function disableInputs() {
        fileGone = true;
        for (const btn of buttons) btn.disabled = true;
        if (passwordInput) passwordInput.disabled = true;
    }
});
