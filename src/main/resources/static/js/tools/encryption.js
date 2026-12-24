(() => {
    const { $, status } = Tools;
    const isFileTool = $('tool').dataset.tool === 'file-encryption';
    const MAX_BYTES = 2 * 1024 * 1024 * 1024; // like an upload
    let file = null;
    let decrypting = false;

    function setMode(decrypt) {
        decrypting = decrypt;
        $('go').textContent = decrypt ? 'Decrypt' : 'Encrypt';
        if (isFileTool) $('repeatRow').classList.toggle('hidden', decrypt);
        warnIfWeak();
    }

    /** Upper estimate from length and kinds of characters, as on the upload page. */
    function warnIfWeak() {
        const password = $('password').value;
        const kinds = [[/[a-z]/, 26], [/[A-Z]/, 26], [/[0-9]/, 10], [/[^a-zA-Z0-9]/, 32]]
            .reduce((sum, [pattern, size]) => sum + (pattern.test(password) ? size : 0), 0);
        const weak = password && password.length * Math.log2(kinds) < 50;
        $('weak').classList.toggle('hidden', !weak || decrypting);
    }

    /** The bytes of a text encrypted here, or null if it is anything else. */
    function encryptedBytes(text) {
        try {
            const bytes = Uint8Array.from(atob(text.replace(/\s/g, '')), (c) => c.charCodeAt(0));
            return E2ECrypto.isEncrypted(bytes.buffer) ? bytes : null;
        } catch (e) {
            return null;
        }
    }

    function toBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i += 32768) {
            binary += String.fromCharCode(...bytes.subarray(i, i + 32768));
        }
        return btoa(binary);
    }

    const work = (data, password) => (decrypting
        ? E2ECrypto.decrypt(data, password, status) : E2ECrypto.encrypt(data, password, status));

    async function runFile(password) {
        const { name } = file;
        const result = await work(await file.arrayBuffer(), password);
        const savedAs = !decrypting ? `${name}.enc` : /.\.enc$/i.test(name) ? name.slice(0, -4) : `decrypted-${name}`;
        Tools.save(result, savedAs);
        status(`Done. Saved as ${savedAs}.${decrypting ? '' : ' Keep the original until you have decrypted this one once.'}`);
    }

    async function runText(password) {
        const text = $('text').value;
        const data = decrypting ? encryptedBytes(text).buffer : new TextEncoder().encode(text);
        const result = await work(data, password);
        $('output').value = decrypting ? new TextDecoder().decode(result) : toBase64(result);
        $('outputLabel').textContent = decrypting ? 'Decrypted text' : 'Encrypted text';
        $('result').classList.remove('hidden');
        status('');
    }

    $('form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const password = $('password').value;
        if (isFileTool && !decrypting && password !== $('repeat').value) {
            status('The two passwords are not the same.', true);
            return;
        }
        // Everything is locked while it runs, so what is shown at the end belongs to what was entered
        const controls = document.querySelectorAll('#form input, #form textarea, #form button, #file');
        controls.forEach((control) => { control.disabled = true; });
        if (!isFileTool) $('result').classList.add('hidden');
        status(decrypting ? 'Decrypting…' : 'Encrypting…');
        await Tools.paint(); // deriving the key blocks the page for a moment
        try {
            await (isFileTool ? runFile(password) : runText(password));
        } catch (error) {
            console.error(error);
            status(error.wrongPassword ? 'Wrong password, or the data was changed after it was encrypted.'
                : error.message === 'Invalid encrypted file format' ? 'The encrypted data is incomplete. Check that it was copied or downloaded completely.'
                : 'This did not work. Your device may not have enough free memory: close other tabs and try again.', true);
        } finally {
            controls.forEach((control) => { control.disabled = false; });
        }
    });

    $('password').addEventListener('input', warnIfWeak);
    $('show').addEventListener('change', () => {
        [$('password'), $('repeat')].filter(Boolean).forEach((input) => {
            input.type = $('show').checked ? 'text' : 'password';
        });
    });

    if (isFileTool) {
        Tools.onFile(async (chosen) => {
            status('');
            try {
                setMode(E2ECrypto.isEncrypted(await chosen.slice(0, 4).arrayBuffer()));
            } catch (e) {
                status('The file could not be read. Choose it again.', true);
                return;
            }
            file = chosen;
            $('go').disabled = false;
            $('password').focus();
        }, MAX_BYTES);
    } else {
        $('text').addEventListener('input', () => setMode(!!encryptedBytes($('text').value)));
        $('copy').addEventListener('click', () => Tools.copy($('output').value, $('copy')));
    }
})();
