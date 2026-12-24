(() => {
    const { $, el, status } = Tools;
    const FONTS = ['Arial', 'Arial Black', 'Avenir', 'Bahnschrift', 'Calibri', 'Cambria', 'Candara', 'Cantarell', 'Comic Sans MS',
        'Consolas', 'Constantia', 'Corbel', 'DejaVu Sans', 'Fira Sans', 'Franklin Gothic Medium', 'Futura', 'Garamond', 'Geneva',
        'Georgia', 'Gill Sans', 'Helvetica Neue', 'Impact', 'Liberation Sans', 'Lucida Console', 'Lucida Grande', 'Menlo',
        'Meiryo', 'Microsoft YaHei', 'Monaco', 'MS Gothic', 'Noto Sans', 'Open Sans', 'Optima', 'Palatino', 'Roboto',
        'Segoe UI', 'Segoe UI Variable', 'SF Pro', 'Tahoma', 'Times New Roman', 'Trebuchet MS', 'Ubuntu', 'Verdana'];

    async function digest(data) {
        const hash = await crypto.subtle.digest('SHA-256', data);
        return Array.from(new Uint8Array(hash, 0, 8), (byte) => byte.toString(16).padStart(2, '0')).join('');
    }

    function context(width, height) {
        const canvas = el('canvas');
        canvas.width = width;
        canvas.height = height;
        return canvas.getContext('2d', { willReadFrequently: true });
    }

    /** Known pixels go in; a browser that protects itself hands out different ones. */
    function addsNoise() {
        const canvas = context(64, 64);
        const known = canvas.createImageData(64, 64);
        for (let i = 0; i < known.data.length; i++) known.data[i] = i % 4 === 3 ? 255 : (i * 31 + (i >> 8) * 17) % 256;
        canvas.putImageData(known, 0, 0);
        return canvas.getImageData(0, 0, 64, 64).data.some((byte, i) => byte !== known.data[i]);
    }

    function drawing() {
        const canvas = context(300, 80);
        canvas.fillStyle = '#f60';
        canvas.fillRect(120, 5, 60, 30);
        canvas.fillStyle = '#069';
        canvas.font = '18px Arial, sans-serif';
        canvas.fillText('Sphinx of black quartz, 🙂', 4, 24);
        canvas.fillStyle = 'rgba(102, 204, 0, 0.7)';
        canvas.font = 'italic 20px Georgia, serif';
        canvas.fillText('judge my vow', 8, 52);
        canvas.arc(240, 45, 25, 0, Math.PI * 1.7);
        canvas.stroke();
        return digest(canvas.getImageData(0, 0, 300, 80).data);
    }

    function graphicsCard() {
        const gl = el('canvas').getContext('webgl');
        const info = gl?.getExtension('WEBGL_debug_renderer_info');
        return gl && gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER);
    }

    function fonts() {
        const canvas = context(1, 1);
        const width = (font) => {
            canvas.font = `40px ${font}`;
            return canvas.measureText('mmmMWLliI0O&1').width;
        };
        const plain = ['monospace', 'serif'].map((base) => [base, width(base)]);
        return FONTS.filter((font) => plain.some(([base, normal]) => width(`"${font}", ${base}`) !== normal)).join(', ');
    }

    async function sound() {
        const audio = new OfflineAudioContext(1, 5000, 44100);
        const tone = audio.createOscillator();
        const compressor = audio.createDynamicsCompressor();
        tone.type = 'triangle';
        tone.frequency.value = 10000;
        tone.connect(compressor).connect(audio.destination);
        tone.start();
        const buffer = await Promise.race([audio.startRendering(),
            new Promise((resolve, reject) => setTimeout(reject, 3000, new Error('no sound')))]);
        return digest(buffer.getChannelData(0));
    }

    const matches = (query) => matchMedia(query).matches;

    // By how far they narrow someone down. Judged in words: exact odds would need data about other visitors.
    const TRAITS = {
        'Strong: often differs from device to device': [
            ['Drawing test', drawing],
            ['Graphics card', graphicsCard],
            ['Installed fonts', fonts],
        ],
        'Medium: shared with many others': [
            ['Sound test', sound],
            ['Browser and system', () => navigator.userAgent],
            ['Languages', () => (navigator.languages || []).join(', ')],
            ['Time zone', () => Intl.DateTimeFormat().resolvedOptions().timeZone],
            ['Screen', () => `${screen.width} × ${screen.height}, scale ${Math.round(devicePixelRatio * 100) / 100}, ${screen.colorDepth} bit`],
        ],
        'Weak: only useful together with the rest': [
            ['Processor cores', () => navigator.hardwareConcurrency],
            ['Memory', () => navigator.deviceMemory && `${navigator.deviceMemory} GB (rounded)`],
            ['Touch points', () => String(navigator.maxTouchPoints)],
            ['Display settings', () => [matches('(prefers-color-scheme: dark)') ? 'dark' : 'light',
                matches('(prefers-reduced-motion: reduce)') && 'reduced motion', matches('(prefers-contrast: more)') && 'more contrast',
                matches('(forced-colors: active)') && 'forced colours', matches('(color-gamut: p3)') && 'wide colour range'].filter(Boolean).join(', ')],
            ['Tracking signals', () => [navigator.globalPrivacyControl && 'Global Privacy Control', navigator.doNotTrack === '1' && 'Do Not Track'].filter(Boolean).join(', ') || 'Not sent'],
        ],
    };

    async function read(trait) {
        try {
            return String(await trait() || '');
        } catch (e) {
            return ''; // blocked
        }
    }

    $('go').addEventListener('click', async () => {
        $('go').disabled = true;
        $('result').replaceChildren();
        status('Reading what websites can read.');
        await Tools.paint();
        try {
            let noise = true;
            try {
                noise = addsNoise();
            } catch (e) { /* reading pictures is blocked, which protects just as well */ }
            const values = {};
            const sections = [];
            for (const [title, traits] of Object.entries(TRAITS)) {
                const rows = [];
                for (const [name, trait] of traits) {
                    const value = trait === drawing && noise ? '' : await read(trait);
                    values[name] = value;
                    rows.push([name, value || (trait === drawing && noise ? 'Protected: your browser changes the picture' : 'Not available')]);
                }
                sections.push(Tools.list(title, rows));
            }
            const strong = ['Drawing test', 'Graphics card', 'Installed fonts'].filter((name) => values[name]).length;
            const [verdict, text] = strong === 3
                ? ['No protection found', 'All three strong traits can be read. Trackers use them to recognise browsers without cookies. How rare yours are cannot be measured here.']
                : strong ? ['Partly protected', `${strong} of the 3 strong traits can be read. Together with the others they may still be enough to recognise a browser.`]
                    : ['Well protected', 'None of the three strong traits can be read. The others are shared with many people, but not worthless.'];
            const id = await digest(new TextEncoder().encode(JSON.stringify(values)));
            $('result').replaceChildren(
                el('div', `notice tool-verdict mb-6${strong === 3 ? ' notice-danger' : ''}`, el('strong', '', verdict), text),
                Tools.list('Your fingerprint', [['All traits combined', id]]), ...sections);
            status('');
            $('go').textContent = 'Test again';
        } catch (e) {
            console.error('Fingerprint test failed', e);
            status('The test could not be carried out in this browser.', true);
        }
        $('go').disabled = false;
    });
})();
