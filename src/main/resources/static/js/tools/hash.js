(() => {
    const { $, el, status } = Tools;
    const ALGORITHMS = [
        ['SHA-256', () => hashwasm.createSHA256()],
        ['SHA-512', () => hashwasm.createSHA512()],
        ['SHA3-256', () => hashwasm.createSHA3(256)],
        ['SHA3-512', () => hashwasm.createSHA3(512)],
        ['BLAKE3', () => hashwasm.createBLAKE3()],
    ];

    let run = 0; // a newer file or text makes the older calculation stop

    /** All hashes of a blob in one pass, without holding it in memory. Null if a newer run took over. */
    async function hashAll(blob) {
        const mine = ++run;
        const hashers = await Promise.all(ALGORITHMS.map(([, create]) => create()));
        const reader = blob.stream().getReader();
        let read = 0;
        let shown = 0;
        for (;;) {
            const { done, value } = await reader.read();
            if (mine !== run) {
                reader.cancel();
                return null;
            }
            if (done) break;
            hashers.forEach((hasher) => hasher.update(value));
            read += value.length;
            if (read - shown > blob.size / 100 && blob.size > 5000000) {
                shown = read;
                status(`Calculating, ${Math.floor(read / blob.size * 100)}%`);
                await new Promise((resolve) => setTimeout(resolve));
            }
        }
        status('');
        return hashers.map((hasher, i) => [ALGORITHMS[i][0], hasher.digest('hex')]);
    }

    async function calculate(blob, show) {
        $('result').classList.add('hidden');
        try {
            const hashes = await hashAll(blob);
            if (hashes) show(hashes);
        } catch (e) {
            console.error(e);
            status('The file could not be read. If it was moved or changed, choose it again.', true);
        }
    }

    function generator() {
        const show = (hashes) => {
            $('result').replaceChildren(...hashes.map(([name, hash]) => {
                const copy = el('button', '', 'Copy');
                copy.type = 'button';
                copy.setAttribute('aria-label', `Copy ${name}`);
                copy.addEventListener('click', () => Tools.copy(hash, copy));
                return el('div', '', el('dt', '', name, copy), el('dd', '', hash));
            }));
            $('result').classList.remove('hidden');
        };
        Tools.onFile((file) => {
            $('text').value = '';
            calculate(file, show);
        });
        $('text').addEventListener('input', () => {
            $('fileLabel').textContent = 'Choose a file or drop it here';
            $('fileHint').textContent = 'Any type and size';
            if ($('text').value) {
                calculate(new Blob([$('text').value]), show);
            } else {
                run++;
                status('');
                $('result').classList.add('hidden');
            }
        });
    }

    function checker() {
        let hashes = null;
        let fileName = '';

        const verdict = (danger, title, text) => {
            $('result').replaceChildren(el('div', `notice tool-verdict${danger ? ' notice-danger' : ''}`,
                el('strong', '', title), text));
            $('result').classList.remove('hidden');
        };

        function compare() {
            if (!hashes) return;
            const input = $('expected').value;
            const expected = input.split('\n').flatMap((line) =>
                (line.match(/(?<![0-9a-z])(?:[0-9a-f]{128}|[0-9a-f]{64})(?![0-9a-z])/gi) || [])
                    .map((hash) => ({ hash: hash.toLowerCase(), line: line.trim() })));
            if (!input.trim()) {
                $('result').classList.add('hidden');
                status('Now paste the expected checksum.');
                return;
            }
            status('');
            if (!expected.length) {
                const old = /(?<![0-9a-z])(?:[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])/i.test(input);
                verdict(true, 'No usable checksum found', old
                    ? 'This looks like MD5 or SHA-1. Files can be forged to match those, so they are not checked here. Look for a SHA-256 checksum.'
                    : 'A checksum here is 64 or 128 characters long, made of 0–9 and a–f. Check that it was copied completely.');
                return;
            }
            for (const [name, hash] of hashes) {
                const match = expected.find((entry) => entry.hash === hash);
                if (match) {
                    // In a list, the match may belong to another entry than the file claims to be
                    verdict(false, 'The file matches', expected.length > 1
                        ? `Its ${name} checksum is in the list, on this line: ${match.line}`
                        : `${fileName} has exactly this ${name} checksum.`);
                    return;
                }
            }
            verdict(true, 'The file does not match', expected.length > 1
                ? 'None of the checksums in the list belongs to this file.'
                : 'It is not the file this checksum was made for: changed, damaged or another version. Do not open it before you know why.');
        }

        Tools.onFile((file) => {
            hashes = null;
            fileName = file.name;
            calculate(file, (result) => {
                hashes = result;
                compare();
            });
        });
        $('expected').addEventListener('input', () => {
            if (hashes) compare();
        });
    }

    $('tool').dataset.tool === 'hash' ? generator() : checker();
})();
