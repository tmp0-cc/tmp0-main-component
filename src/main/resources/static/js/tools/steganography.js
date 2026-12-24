/**
 * Hides encrypted bytes in other files. Kept apart from the page so that it can be tested.
 *
 * What is stored is salt (16 bytes), masked length (4 bytes) and AES-256-GCM data. All of it looks random, there is
 * no mark: whether something is hidden only shows with the right password. Key, mask and places come from Argon2id.
 *
 * A carrier offers slots of one bit each: {slots, get(slot), set(slot, bit)}. Pictures and sound are carriers.
 * Formats that would not survive small changes get the data attached where their readers ignore it.
 */
const Stego = {
    SALT: 16,
    OVERHEAD: 16 + 4 + 16, // salt, length, GCM tag

    /** Password and key file as one secret. A password has no line break, so the two cannot be confused. */
    async secret(password, keyFile) {
        if (!keyFile) return password;
        const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', keyFile));
        return `${password}\n${Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
    },

    async keys(secret, salt) {
        const { hash } = await argon2.hash({
            pass: secret, salt, time: E2ECrypto.ARGON2_TIME_COST, mem: E2ECrypto.ARGON2_MEMORY_COST,
            parallelism: E2ECrypto.ARGON2_PARALLELISM, hashLen: 48, type: argon2.ArgonType.Argon2id,
        });
        const view = new DataView(hash.buffer, hash.byteOffset, 48);
        return {
            key: await crypto.subtle.importKey('raw', hash.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']),
            mask: view.getUint32(32), start: view.getUint32(36), step: view.getUint32(40),
        };
    },

    // The key is used once, because every salt is new. That is why the IV can be constant.
    CIPHER: { name: 'AES-GCM', iv: new Uint8Array(12) },

    /** @return {salt, keys, body}, body being the masked length and the encrypted data */
    async seal(content, secret) {
        const salt = crypto.getRandomValues(new Uint8Array(Stego.SALT));
        const keys = await Stego.keys(secret, salt);
        const data = new Uint8Array(await crypto.subtle.encrypt(Stego.CIPHER, keys.key, content));
        const body = new Uint8Array(4 + data.length);
        new DataView(body.buffer).setUint32(0, (data.length ^ keys.mask) >>> 0);
        body.set(data, 4);
        return { salt, keys, body };
    },

    /** The length behind the mask, or 0 if it cannot be right: then the secret is wrong or nothing is there. */
    length(head, keys, max) {
        const length = (new DataView(head.buffer, head.byteOffset, 4).getUint32(0) ^ keys.mask) >>> 0;
        return length >= 16 && length <= max ? length : 0;
    },

    async unseal(data, keys) {
        try {
            return new Uint8Array(await crypto.subtle.decrypt(Stego.CIPHER, keys.key, data));
        } catch (e) {
            return null;
        }
    },

    // --- Bits in pictures and sound ---

    capacity: (carrier) => Math.max(0, Math.floor(carrier.slots / 8) - Stego.OVERHEAD),

    /** Visits every slot after the salt once, in steps that depend on the key, so the data is spread evenly. */
    walk(carrier, keys) {
        const first = Stego.SALT * 8;
        const count = carrier.slots - first;
        const gcd = (a, b) => (b ? gcd(b, a % b) : a);
        let step = keys.step % count || 1;
        while (gcd(step, count) !== 1) step++;
        let at = keys.start % count;
        return () => {
            const slot = first + at;
            at = (at + step) % count;
            return slot;
        };
    },

    put(carrier, next, bytes) {
        for (const byte of bytes) for (let bit = 7; bit >= 0; bit--) carrier.set(next(), (byte >> bit) & 1);
    },

    take(carrier, next, count) {
        const out = new Uint8Array(count);
        for (let i = 0; i < count * 8; i++) out[i >> 3] |= carrier.get(next()) << (7 - (i & 7));
        return out;
    },

    inOrder: () => { let slot = 0; return () => slot++; },

    embed(carrier, { salt, keys, body }) {
        if (body.length - 20 > Stego.capacity(carrier)) throw new Error('capacity');
        Stego.put(carrier, Stego.inOrder(), salt);
        Stego.put(carrier, Stego.walk(carrier, keys), body);
    },

    /** @param known keys derived before, for checking a result without the slow derivation */
    async extract(carrier, secret, known) {
        if (carrier.slots <= Stego.OVERHEAD * 8) return null;
        const keys = known || await Stego.keys(secret, Stego.take(carrier, Stego.inOrder(), Stego.SALT));
        const next = Stego.walk(carrier, keys);
        const length = Stego.length(Stego.take(carrier, next, 4), keys, Stego.capacity(carrier) + 16);
        return length ? Stego.unseal(Stego.take(carrier, next, length), keys) : null;
    },

    /** The neighbouring value with the other lowest bit. Up or down by chance: always setting the bit is easy to measure. */
    nudge: (value, min, max) => (value <= min ? value + 1 : value >= max ? value - 1 : value + (Math.random() < 0.5 ? 1 : -1)),

    /** Red, green and blue of opaque pixels. A canvas does not keep the exact colours of transparent ones. */
    pixels(data) {
        const total = data.length / 4;
        let opaque = 0;
        for (let i = 3; i < data.length; i += 4) if (data[i] === 255) opaque++;
        let map = null;
        if (opaque < total) {
            map = new Uint32Array(opaque);
            for (let i = 0, at = 0; i < total; i++) if (data[i * 4 + 3] === 255) map[at++] = i;
        }
        const index = (slot) => {
            const pixel = Math.floor(slot / 3);
            return (map ? map[pixel] : pixel) * 4 + slot % 3;
        };
        return {
            slots: opaque * 3,
            get: (slot) => data[index(slot)] & 1,
            set(slot, bit) {
                const i = index(slot);
                if ((data[i] & 1) !== bit) data[i] = Stego.nudge(data[i], 0, 255);
            },
        };
    },

    /** The samples of an uncompressed WAV file, changed in place. Null for anything else. */
    samples(bytes) {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        const tag = (at) => String.fromCharCode(...bytes.subarray(at, at + 4));
        if (bytes.length < 12 || tag(0) !== 'RIFF' || tag(8) !== 'WAVE') return null;
        let width = 0;
        for (let at = 12; at + 8 <= bytes.length;) {
            const size = view.getUint32(at + 4, true);
            const from = at + 8;
            if (tag(at) === 'fmt ' && from + 16 <= bytes.length) {
                let format = view.getUint16(from, true);
                if (format === 0xFFFE && size >= 26 && from + 26 <= bytes.length) format = view.getUint16(from + 24, true);
                const bits = view.getUint16(from + 14, true);
                if (format !== 1 || ![8, 16, 24].includes(bits)) return null;
                width = bits / 8;
            } else if (tag(at) === 'data') {
                if (!width) return null;
                const half = 2 ** (width * 8 - 1);
                return {
                    slots: Math.floor(Math.min(size, bytes.length - from) / width),
                    get: (slot) => bytes[from + slot * width] & 1,
                    set(slot, bit) {
                        const i = from + slot * width;
                        if ((bytes[i] & 1) === bit) return;
                        let value = 0;
                        for (let b = width - 1; b >= 0; b--) value = value * 256 + bytes[i + b];
                        const signed = width > 1; // 8-bit samples are not
                        if (signed && value >= half) value -= half * 2;
                        value = Stego.nudge(value, signed ? -half : 0, signed ? half - 1 : 255);
                        for (let b = 0; b < width; b++) bytes[i + b] = (value >> (8 * b)) & 255;
                    },
                };
            }
            at = from + size + (size & 1);
        }
        return null;
    },

    /** A 16-bit WAV file from decoded sound. */
    wav(channels, rate) {
        const size = channels[0].length * channels.length * 2;
        const bytes = new Uint8Array(44 + size);
        const view = new DataView(bytes.buffer);
        const text = (at, value) => bytes.set(new TextEncoder().encode(value), at);
        text(0, 'RIFF'); view.setUint32(4, 36 + size, true); text(8, 'WAVEfmt ');
        view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, channels.length, true);
        view.setUint32(24, rate, true); view.setUint32(28, rate * channels.length * 2, true);
        view.setUint16(32, channels.length * 2, true); view.setUint16(34, 16, true);
        text(36, 'data'); view.setUint32(40, size, true);
        let at = 44;
        for (let i = 0; i < channels[0].length; i++) {
            for (const channel of channels) {
                view.setInt16(at, Math.max(-32768, Math.min(32767, Math.round(channel[i] * 32767))), true);
                at += 2;
            }
        }
        return bytes;
    },

    // --- Attached to the end of a file ---

    /** "jpeg", "gif", "pdf", "video" (also HEIC and M4A, built alike), or "" for files that are opened instead. */
    kind(bytes) {
        const start = String.fromCharCode(...bytes.subarray(0, 12));
        if (start.startsWith('\xFF\xD8\xFF')) return 'jpeg';
        if (start.startsWith('GIF8')) return 'gif';
        if (start.startsWith('%PDF-')) return 'pdf';
        return start.slice(4, 8) === 'ftyp' ? 'video' : '';
    },

    /** Where the last "startxref" begins. PDF readers start there and follow it to the content. */
    pdfTail(bytes) {
        const from = Math.max(0, bytes.length - 2048);
        const at = Array.from(bytes.subarray(from), (byte) => String.fromCharCode(byte)).join('').lastIndexOf('startxref');
        return at < 0 ? -1 : from + at;
    },

    /** Encrypted data, masked length, salt: read from the end. Videos get it in a box that players skip. */
    attach(bytes, kind, { salt, body }) {
        const block = [body.subarray(4), body.subarray(0, 4), salt];
        const parts = [bytes, ...block];
        if (kind === 'video') {
            const box = new Uint8Array(8);
            new DataView(box.buffer).setUint32(0, 8 + body.length + salt.length);
            box.set(new TextEncoder().encode('free'), 4);
            parts.splice(1, 0, box);
        } else if (kind === 'pdf') {
            const tail = Stego.pdfTail(bytes);
            if (tail < 0) throw new Error('pdf');
            parts.push(Uint8Array.of(10), bytes.subarray(tail));
        }
        const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
        let at = 0;
        for (const part of parts) {
            out.set(part, at);
            at += part.length;
        }
        return out;
    },

    async detach(bytes, kind, secret, known) {
        const end = kind === 'pdf' ? Stego.pdfTail(bytes) - 1 : bytes.length;
        const head = end - Stego.SALT - 4;
        if (head < 16) return null;
        const keys = known || await Stego.keys(secret, bytes.slice(head + 4, end));
        const length = Stego.length(bytes.subarray(head, head + 4), keys, head);
        return length ? Stego.unseal(bytes.subarray(head - length, head), keys) : null;
    },

    // --- What is hidden ---

    async pipe(data, stream) {
        return new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(stream)).arrayBuffer());
    },

    /** Text and files as one block, compressed if that saves space. The first byte says which. */
    async pack(text, files) {
        const about = new TextEncoder().encode(JSON.stringify({ text, files: files.map(({ name, data }) => ({ name, size: data.length })) }));
        const length = new Uint8Array(4);
        new DataView(length.buffer).setUint32(0, about.length);
        const plain = new Uint8Array(await new Blob([length, about, ...files.map(({ data }) => data)]).arrayBuffer());
        const small = await Stego.pipe(plain, new CompressionStream('deflate-raw'));
        const best = small.length < plain.length ? small : plain;
        const out = new Uint8Array(1 + best.length);
        out[0] = best === small ? 1 : 0;
        out.set(best, 1);
        return out;
    },

    async unpack(block) {
        const plain = block[0] ? await Stego.pipe(block.subarray(1), new DecompressionStream('deflate-raw')) : block.slice(1);
        let at = 4 + new DataView(plain.buffer).getUint32(0);
        const { text, files } = JSON.parse(new TextDecoder().decode(plain.subarray(4, at)));
        return { text, files: files.map(({ name, size }) => ({ name, data: plain.subarray(at, at += size) })) };
    },
};

if (typeof document !== 'undefined') (() => {
    const { $, status } = Tools;
    const MAX_BYTES = 256 * 1024 * 1024; // several copies are in memory at once
    let cover = null; // { bytes, kind, extension }

    const hiding = () => $('hide').checked;

    /** @param exact take the stored numbers as they are, instead of adapting the colours to the screen */
    async function openPicture(bytes, exact) {
        const image = await createImageBitmap(new Blob([bytes]), exact ? { colorSpaceConversion: 'none', premultiplyAlpha: 'none' } : {});
        const canvas = Tools.el('canvas');
        canvas.width = image.width;
        canvas.height = image.height;
        const context = canvas.getContext('2d', { willReadFrequently: true });
        context.drawImage(image, 0, 0);
        image.close();
        const picture = context.getImageData(0, 0, canvas.width, canvas.height);
        return Object.assign(Stego.pixels(picture.data), {
            name: 'picture.png',
            async output() {
                context.putImageData(picture, 0, 0);
                const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
                if (!blob) throw new Error('size');
                return new Uint8Array(await blob.arrayBuffer());
            },
        });
    }

    function openWav(bytes) {
        const carrier = Stego.samples(bytes);
        return carrier && Object.assign(carrier, { name: 'sound.wav', output: async () => bytes });
    }

    /** Opens the chosen file for hiding: as WAV, as a picture, or as any other sound the browser can play. */
    async function openCover() {
        const wav = openWav(cover.bytes.slice());
        if (wav) return wav;
        try {
            return await openPicture(cover.bytes, false);
        } catch (e) { /* not a picture */ }
        let sound;
        try {
            sound = await new OfflineAudioContext(1, 1, 44100).decodeAudioData(cover.bytes.slice().buffer);
        } catch (e) {
            throw new Error('format');
        }
        return openWav(Stego.wav(Array.from({ length: sound.numberOfChannels }, (_, i) => sound.getChannelData(i)), sound.sampleRate));
    }

    const attaching = () => cover.kind && !(cover.kind === 'jpeg' && $('method').value === 'pixels');

    /** The result must stay small enough to be opened here again; 4 KB cover everything that is added. */
    const attachRoom = () => Math.max(0, MAX_BYTES - cover.bytes.length - 4096);

    async function hide(secret) {
        const chosen = [...$('secret').files];
        const text = $('text').value;
        if (!text && !chosen.length) throw new Error('empty');
        if (chosen.reduce((sum, file) => sum + file.size, 0) > MAX_BYTES) throw new Error('large');
        const files = await Promise.all(chosen.map(async (file) => ({ name: file.name, data: new Uint8Array(await file.arrayBuffer()) })));
        const content = await Stego.pack(text, files);
        const carrier = attaching() ? null : await openCover();
        const room = carrier ? Stego.capacity(carrier) : attachRoom();
        if (content.length > room) throw Object.assign(new Error('capacity'), { bytes: content.length, room });
        const sealed = await Stego.seal(content, secret);
        let result;
        let check;
        if (carrier) {
            Stego.embed(carrier, sealed);
            result = await carrier.output();
            check = await Stego.extract(openWav(result) || await openPicture(result, true), null, sealed.keys);
        } else {
            result = Stego.attach(cover.bytes, cover.kind, sealed);
            check = await Stego.detach(result, cover.kind, null, sealed.keys);
        }
        // Browsers that protect against fingerprinting change pictures slightly, which would destroy the content
        if (!check || check.length !== content.length || check.some((byte, i) => byte !== content[i])) throw new Error('canvas');
        const name = carrier ? carrier.name : `copy.${cover.extension}`;
        Tools.save(result, name);
        status(`Saved as ${name}, ${Tools.size(result.length)}. Take the content out once to check it before you delete anything.`);
    }

    async function takeOut(secret) {
        let content;
        if (cover.kind) {
            content = await Stego.detach(cover.bytes, cover.kind, secret);
        } else {
            let carrier = openWav(cover.bytes);
            try {
                carrier = carrier || await openPicture(cover.bytes, true);
            } catch (e) {
                throw new Error('nothing'); // nothing this tool makes
            }
            content = await Stego.extract(carrier, secret);
        }
        if (!content) throw new Error('nothing');
        const { text, files } = await Stego.unpack(content);
        $('output').value = text;
        $('outputRow').classList.toggle('hidden', !text);
        $('files').replaceChildren(...files.map(({ name, data }) => {
            const button = Tools.el('button', 'btn-secondary tool-button', `Save ${name} (${Tools.size(data.length)})`);
            button.addEventListener('click', () => Tools.save(data, name));
            return button;
        }));
        $('result').classList.remove('hidden');
        status('Done.');
    }

    const MESSAGES = {
        secret: () => 'Enter a password, choose a key file, or use both.',
        empty: () => 'Enter a text or choose files to hide.',
        large: () => `The files are too large together. The limit is ${Tools.size(MAX_BYTES)}.`,
        capacity: ({ bytes, room }) => `This needs ${Tools.size(bytes)} after compression, but there is room for ${Tools.size(room)}. Choose another file or hide less.`,
        canvas: () => 'Your browser protects against fingerprinting and changes pictures slightly, which destroys the hidden content. Allow canvas access for this site and try again.',
        format: () => 'Nothing can be hidden in this file. Choose a picture, sound, PDF, or an MP4 or MOV video.',
        pdf: () => 'This PDF is damaged or unusual, so nothing can be hidden in it.',
        nothing: () => 'Nothing was found. Either the password or key file is wrong, the file was changed after hiding, or there is nothing in it.',
    };
    const explain = (error) => {
        console.warn(error);
        status(MESSAGES[error.message]?.(error)
            ?? 'This did not work. Your device may not have enough free memory: close other tabs or use a smaller file.', true);
    };

    /** Everything is locked while it runs, so what is shown at the end belongs to what was entered. */
    async function locked(message, work) {
        const controls = document.querySelectorAll('.tool-form input, .tool-form textarea, .tool-form select, .tool-form button, #file');
        controls.forEach((control) => { control.disabled = true; });
        $('result').classList.add('hidden');
        status(message);
        await Tools.paint(); // deriving the key blocks the page for a moment
        try {
            await work();
        } catch (error) {
            explain(error);
        } finally {
            controls.forEach((control) => { control.disabled = false; });
        }
    }

    /** Shows what fits the chosen file and direction. */
    async function update() {
        $('hideRows').classList.toggle('hidden', !hiding());
        $('methodRow').classList.toggle('hidden', !hiding() || cover?.kind !== 'jpeg');
        $('go').textContent = hiding() ? 'Hide and save' : 'Take out';
        $('form').classList.toggle('hidden', !cover);
        $('result').classList.add('hidden');
        status('');
        if (!cover || !hiding()) return;
        await locked('Opening…', async () => {
            if (attaching()) {
                status(`There is room for ${Tools.size(attachRoom())} after compression. The file grows by that much.`);
                return;
            }
            try {
                status(`There is room for ${Tools.size(Stego.capacity(await openCover()))} after compression.`);
            } catch (e) {
                $('form').classList.add('hidden');
                throw e;
            }
        });
    }

    $('form').addEventListener('submit', async (e) => {
        e.preventDefault();
        await locked(hiding() ? 'Hiding…' : 'Taking it out…', async () => {
            const keyFile = $('keyFile').files[0];
            if (!$('password').value && !keyFile) throw new Error('secret');
            const secret = await Stego.secret($('password').value, keyFile && await keyFile.arrayBuffer());
            await (hiding() ? hide : takeOut)(secret);
        });
    });

    [$('hide'), $('pull'), $('method')].forEach((control) => control.addEventListener('change', update));
    $('show').addEventListener('change', () => { $('password').type = $('show').checked ? 'text' : 'password'; });
    $('copy').addEventListener('click', () => Tools.copy($('output').value, $('copy')));

    Tools.onFile(async (file) => {
        if ($('file').disabled) return; // dropped while the last one is still being worked on
        cover = null;
        try {
            const bytes = new Uint8Array(await file.arrayBuffer());
            cover = { bytes, kind: Stego.kind(bytes), extension: (/\.([a-z0-9]{1,5})$/i.exec(file.name) || [])[1] || 'bin' };
        } catch (e) {
            explain(e);
            return;
        }
        await update();
    }, MAX_BYTES);
})();
