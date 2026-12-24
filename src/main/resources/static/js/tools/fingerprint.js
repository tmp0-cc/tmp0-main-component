/** Judges what was read. Kept apart from the page so that it can be tested. */
const Fingerprint = {
    /** Systems that legitimately report each other's names count as one: iPads say Mac, Android says Linux. */
    family(text) {
        if (/win/i.test(text) && !/darwin/i.test(text)) return 'Windows';
        if (/mac|iphone|ipad|ipod|ios/i.test(text)) return 'Apple';
        return /linux|android|cros|chrom(e|ium) ?os|x11/i.test(text) ? 'Linux or Android' : '';
    },

    /** Facts that do not fit together. Missing facts are not held against the browser. */
    contradictions({ userAgent, platform, hintPlatform, language, languages, offset, zoneOffset, automated, patched }) {
        const system = Fingerprint.family((/\(([^)]*)\)/.exec(userAgent || '') || [])[1] || '');
        const differs = (other) => system && Fingerprint.family(other || '') && Fingerprint.family(other) !== system;
        return [
            differs(platform) && ['System', `The browser calls itself ${system}, but the platform is ${platform}`],
            differs(hintPlatform) && ['System details', `The browser calls itself ${system}, but its details say ${hintPlatform}`],
            language && languages?.length && languages[0] !== language && ['Language', `${language} is set, but ${languages[0]} comes first in the list`],
            Number.isFinite(offset) && Number.isFinite(zoneOffset) && offset !== zoneOffset && ['Time zone', 'The clock does not match the time zone'],
            automated && ['Remote control', 'The browser says that a program controls it'],
            patched?.length && ['Replaced functions', patched.join(', ')],
        ].filter(Boolean);
    },

    /** Four characters per trait, so that two results can be compared trait by trait. "----" could not be read. */
    PREFIX: 'fp2-',
    code: (hashes) => Fingerprint.PREFIX + hashes.map((hash) => (hash ? hash.slice(0, 4) : '----')).join(''),

    /** @return for each trait "same", "different" or "unknown"; null if a code is not one of ours */
    compare(a, b) {
        const [x, y] = [a, b].map((code) => {
            const text = code.trim();
            return text.startsWith(Fingerprint.PREFIX) && /^([0-9a-f]{4}|----)+$/.test(text.slice(4)) ? text.slice(4).match(/.{4}/g) : null;
        });
        if (!x || !y || x.length !== y.length) return null;
        return x.map((part, i) => (part === '----' && y[i] === '----' ? 'unknown' : part === y[i] ? 'same' : 'different'));
    },
};

if (typeof document !== 'undefined') (() => {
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

    const digestText = (text) => digest(new TextEncoder().encode(text));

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

    function webgl(size) {
        const canvas = el('canvas');
        canvas.width = canvas.height = size;
        return canvas.getContext('webgl');
    }

    function pixels(gl, size) {
        const data = new Uint8Array(size * size * 4);
        gl.readPixels(0, 0, size, size, gl.RGBA, gl.UNSIGNED_BYTE, data);
        return data;
    }

    /** The same check as addsNoise for 3D pictures, which some browsers protect separately. */
    function addsNoise3d() {
        const gl = webgl(32);
        if (!gl) return false; // nothing to read, and drawing3d says so
        const color = (i) => [(i * 37) % 256, (i * 59) % 256, (i * 83) % 256, 255];
        gl.enable(gl.SCISSOR_TEST);
        for (let i = 0; i < 64; i++) {
            gl.scissor((i % 8) * 4, (i >> 3) * 4, 4, 4);
            gl.clearColor(...color(i).map((part) => part / 255));
            gl.clear(gl.COLOR_BUFFER_BIT);
        }
        return pixels(gl, 32).some((byte, at) => {
            const [x, y] = [(at >> 2) % 32, at >> 7];
            return byte !== color((y >> 2) * 8 + (x >> 2))[at % 4];
        });
    }

    function drawing3d() {
        const gl = webgl(128);
        if (!gl) return '';
        const program = gl.createProgram();
        for (const [type, code] of [
            [gl.VERTEX_SHADER, 'attribute vec2 p; varying vec2 v; void main() { v = p; gl_Position = vec4(p, 0.0, 1.0); }'],
            [gl.FRAGMENT_SHADER, 'precision mediump float; varying vec2 v; void main() { gl_FragColor = vec4(abs(sin(v.x * 37.0)), abs(cos(v.y * 23.0 + v.x)), fract(v.x * v.y * 91.0), 1.0); }'],
        ]) {
            const shader = gl.createShader(type);
            gl.shaderSource(shader, code);
            gl.compileShader(shader);
            gl.attachShader(program, shader);
        }
        gl.linkProgram(program);
        if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return '';
        gl.useProgram(program);
        gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-0.9, -0.8, 0.95, -0.4, 0.1, 0.9]), gl.STATIC_DRAW);
        const position = gl.getAttribLocation(program, 'p');
        gl.enableVertexAttribArray(position);
        gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        return digest(pixels(gl, 128));
    }

    async function graphicsLimits() {
        const gl = webgl(1);
        if (!gl) return '';
        const extensions = gl.getSupportedExtensions() || [];
        const limits = ['MAX_TEXTURE_SIZE', 'MAX_RENDERBUFFER_SIZE', 'MAX_VIEWPORT_DIMS', 'MAX_VERTEX_UNIFORM_VECTORS', 'MAX_FRAGMENT_UNIFORM_VECTORS',
            'MAX_VARYING_VECTORS', 'MAX_VERTEX_ATTRIBS', 'MAX_TEXTURE_IMAGE_UNITS', 'ALIASED_LINE_WIDTH_RANGE', 'ALIASED_POINT_SIZE_RANGE']
            .map((name) => String(gl.getParameter(gl[name])));
        return `${extensions.length} extensions, pictures up to ${limits[0]} pixels, ${await digestText([...limits, ...extensions].join())}`;
    }

    async function webgpu() {
        const info = (await navigator.gpu?.requestAdapter())?.info;
        return info && [info.vendor, info.architecture, info.device, info.description].filter(Boolean).join(', ');
    }

    /** Chromium only: more exact than the browser name, which is deliberately vague there. */
    async function details() {
        const hints = await navigator.userAgentData?.getHighEntropyValues(['platformVersion', 'architecture', 'bitness', 'model', 'fullVersionList']);
        return hints && [`${hints.platform} ${hints.platformVersion || ''}`.trim(), hints.model,
            hints.architecture && `${hints.architecture} ${hints.bitness || ''}`.trim(),
            ...(hints.fullVersionList || []).filter(({ brand }) => !/not.?a.?brand/i.test(brand.replace(/[^a-z]/gi, '')))
                .map(({ brand, version }) => `${brand} ${version}`)].filter(Boolean).join(', ');
    }

    async function voices() {
        if (!window.speechSynthesis) return '';
        // Loaded on first use. Online voices arrive at any later point and would make two tests differ.
        const local = () => speechSynthesis.getVoices().filter((voice) => voice.localService);
        for (let i = 0; i < 20 && !local().length; i++) await new Promise((resolve) => setTimeout(resolve, 100));
        const names = local().map((voice) => `${voice.name} ${voice.lang}`).sort();
        return names.length && `${names.length} voices, ${await digestText(names.join())}`;
    }

    function textSizes() {
        const canvas = context(1, 1);
        return digestText(['serif', 'sans-serif', 'monospace', 'cursive', 'system-ui'].flatMap((font) => {
            canvas.font = `72px ${font}`;
            return ['mmMwWLliI0O&1', '🙂👩‍💻🏳️‍🌈', 'ﷺ ௵ 漢字 ไทย'].map((text) => {
                const size = canvas.measureText(text);
                return [size.width, size.actualBoundingBoxAscent, size.actualBoundingBoxDescent, size.actualBoundingBoxRight].join();
            });
        }).join());
    }

    async function keyboard() {
        const layout = await navigator.keyboard?.getLayoutMap();
        return layout && ['KeyQ', 'KeyW', 'KeyE', 'KeyR', 'KeyT', 'KeyY', 'KeyZ', 'Semicolon', 'Quote', 'BracketLeft', 'Minus']
            .map((key) => layout.get(key) || '').join(' ').trim();
    }

    function formats() {
        const media = el('video');
        const playable = Object.entries({ 'H.264': 'video/mp4; codecs="avc1.42E01E"', 'H.265': 'video/mp4; codecs="hvc1.1.6.L93.B0"',
            AV1: 'video/mp4; codecs="av01.0.05M.08"', VP9: 'video/webm; codecs="vp9"', HLS: 'application/vnd.apple.mpegurl', AAC: 'audio/mp4; codecs="mp4a.40.2"',
            'Dolby AC-3': 'audio/mp4; codecs="ac-3"', FLAC: 'audio/flac', Opus: 'audio/webm; codecs="opus"', Vorbis: 'audio/ogg; codecs="vorbis"' })
            .filter(([, type]) => media.canPlayType(type)).map(([name]) => name);
        const calls = window.RTCRtpReceiver?.getCapabilities?.('video')?.codecs.length;
        return [...playable, calls && `${calls} for video calls`].filter(Boolean).join(', ');
    }

    const rounding = () => digestText([Math.tan(-1e300), Math.sinh(1), Math.cosh(1), Math.expm1(1), Math.exp(100), Math.pow(Math.PI, -100),
        Math.acosh(1e300), Math.atanh(0.5), Math.cbrt(100)].join());

    /** Collects what the browser says about itself in several places. */
    function facts() {
        const now = new Date();
        now.setMilliseconds(0);
        const inZone = (timeZone) => new Date(now.toLocaleString('en-US', { timeZone })).getTime();
        const native = (f) => typeof f !== 'function' || Function.prototype.toString.call(f).includes('[native code]');
        const getter = (type, name) => Object.getOwnPropertyDescriptor(type.prototype, name)?.get;
        const watched = {
            'picture reading': [HTMLCanvasElement.prototype.toDataURL, CanvasRenderingContext2D.prototype.getImageData],
            'text measuring': [CanvasRenderingContext2D.prototype.measureText],
            'graphics card': [window.WebGLRenderingContext?.prototype.getParameter],
            sound: [window.AudioBuffer?.prototype.getChannelData],
            'time zone': [Date.prototype.getTimezoneOffset, Intl.DateTimeFormat.prototype.resolvedOptions],
            'browser details': ['userAgent', 'platform', 'languages', 'hardwareConcurrency'].map((name) => getter(Navigator, name)),
            screen: ['width', 'height'].map((name) => getter(Screen, name)),
        };
        return {
            userAgent: navigator.userAgent, platform: navigator.platform, hintPlatform: navigator.userAgentData?.platform,
            language: navigator.language, languages: navigator.languages,
            offset: now.getTimezoneOffset(),
            zoneOffset: Math.round((inZone('UTC') - inZone(Intl.DateTimeFormat().resolvedOptions().timeZone)) / 60000),
            automated: navigator.webdriver,
            patched: Object.keys(watched).filter((name) => !watched[name].every(native)),
        };
    }

    function graphicsCard() {
        const gl = webgl(1);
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
        const buffer = await audio.startRendering();
        return digest(buffer.getChannelData(0));
    }

    const matches = (query) => matchMedia(query).matches;

    // The order is part of Fingerprint.code: change PREFIX with it.
    // By how far they narrow someone down. Judged in words: exact odds would need data about other visitors.
    const TRAITS = {
        'Strong: often differs from device to device': [
            ['Drawing test', drawing],
            ['3D drawing test', drawing3d],
            ['Graphics card', graphicsCard],
            ['Installed fonts', fonts],
        ],
        'Medium: shared with many others': [
            ['Sound test', sound],
            ['Text sizes', textSizes],
            ['Graphics limits', graphicsLimits],
            ['Graphics card family', webgpu],
            ['Voices for reading aloud', voices],
            ['Keyboard layout', keyboard],
            ['Browser and system', () => navigator.userAgent],
            ['Exact versions and device', details],
            ['Languages', () => (navigator.languages || []).join(', ')],
            ['Time zone', () => Intl.DateTimeFormat().resolvedOptions().timeZone],
            ['Screen', () => `${screen.width} × ${screen.height}, scale ${Math.round(devicePixelRatio * 100) / 100}, ${screen.colorDepth} bit`],
            ['Screen without task bar', () => `${screen.availWidth} × ${screen.availHeight}`],
        ],
        'Weak: only useful together with the rest': [
            ['Processor cores', () => navigator.hardwareConcurrency],
            ['Memory', () => navigator.deviceMemory && `${navigator.deviceMemory} GB (rounded)`],
            ['Touch points', () => String(navigator.maxTouchPoints)],
            ['Mouse or touch', () => [matches('(any-pointer: fine)') && 'exact pointer', matches('(any-pointer: coarse)') && 'touch', matches('(any-hover: hover)') && 'can hover'].filter(Boolean).join(', ')],
            ['Video and sound formats', formats],
            ['Dates and numbers', () => `${new Date(2026, 11, 24, 18).toLocaleString()}, ${(1234567.891).toLocaleString()}`],
            ['Rounding in calculations', rounding],
            ['Display settings', () => [matches('(prefers-color-scheme: dark)') ? 'dark' : 'light',
                matches('(prefers-reduced-motion: reduce)') && 'reduced motion', matches('(prefers-contrast: more)') && 'more contrast',
                matches('(forced-colors: active)') && 'forced colours', matches('(color-gamut: p3)') && 'wide colour range'].filter(Boolean).join(', ')],
            ['Tracking signals', () => [navigator.globalPrivacyControl && 'Global Privacy Control', navigator.doNotTrack === '1' && 'Do Not Track'].filter(Boolean).join(', ') || 'Not sent'],
        ],
    };

    const STRONG = Object.values(TRAITS)[0].map(([name]) => name);
    const NAMES = Object.values(TRAITS).flat().map(([name]) => name);
    let code = '';

    /** A trait that never answers counts as blocked. */
    async function read(trait) {
        try {
            return String(await Promise.race([trait(), new Promise((resolve) => setTimeout(resolve, 3000))]) || '');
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
            const noisy = (check) => {
                try {
                    return check();
                } catch (e) {
                    return true; // reading pictures is blocked, which protects just as well
                }
            };
            const changed = new Set([noisy(addsNoise) && drawing, noisy(addsNoise3d) && drawing3d]);
            const values = {};
            const sections = [];
            for (const [title, traits] of Object.entries(TRAITS)) {
                const rows = [];
                for (const [name, trait] of traits) {
                    const value = changed.has(trait) ? '' : await read(trait);
                    values[name] = value;
                    rows.push([name, value || (changed.has(trait) ? 'Protected: your browser changes the picture' : 'Not available')]);
                }
                sections.push(Tools.list(title, rows));
            }
            const strong = STRONG.filter((name) => values[name]).length;
            const [verdict, text] = strong === STRONG.length
                ? ['No protection found', 'All strong traits can be read. Trackers use them to recognise browsers without cookies. How rare yours are cannot be measured here.']
                : strong ? ['Partly protected', `${strong} of the ${STRONG.length} strong traits can be read. Together with the others they may still be enough to recognise a browser.`]
                    : ['Well protected', 'None of the strong traits can be read. The others are shared with many people, but not worthless.'];
            const id = await digestText(JSON.stringify(values));
            code = Fingerprint.code(await Promise.all(NAMES.map((name) => values[name] && digestText(values[name]))));
            let odd = null;
            try {
                odd = Fingerprint.contradictions(facts());
            } catch (e) { /* then nothing can be said about them */ }
            $('result').replaceChildren(
                el('div', `notice tool-verdict mb-6${strong === STRONG.length ? ' notice-danger' : ''}`, el('strong', '', verdict), text),
                Tools.list('Your fingerprint', [['All traits combined', id], ['Traits read', `${NAMES.filter((name) => values[name]).length} of ${NAMES.length}`]]),
                Tools.list('Contradictions: they make a browser stand out', odd?.length ? odd : [['Result', odd ? 'None found' : 'Could not be checked']]),
                ...sections);
            $('comparison').replaceChildren();
            $('compare').hidden = false;
            status('');
            $('go').textContent = 'Test again';
        } catch (e) {
            console.error('Fingerprint test failed', e);
            status('The test could not be carried out in this browser.', true);
        }
        $('go').disabled = false;
    });

    $('copy').addEventListener('click', () => Tools.copy(code, $('copy')));
    $('compare').addEventListener('submit', (e) => {
        e.preventDefault();
        const result = Fingerprint.compare($('earlier').value, code);
        if (!result) {
            $('comparison').replaceChildren(el('p', 'tool-status is-error', 'This is not a code from this test, or it comes from an older version of it.'));
            return;
        }
        const named = (kind) => NAMES.filter((name, i) => result[i] === kind);
        const same = named('same');
        const different = named('different');
        const strong = same.filter((name) => STRONG.includes(name)).length;
        const [title, text] = !different.length
            ? ['Both results are identical', 'A website could take both visits for the same browser.']
            : strong ? ['Many traces remain', `${strong} of the ${STRONG.length} strong traits are the same. A website could still link both visits.`]
                : ['No strong trait in common', 'That makes it harder to link both visits, but the remaining matches can still help.'];
        $('comparison').replaceChildren(
            el('div', `notice tool-verdict mb-6${strong || !different.length ? ' notice-danger' : ''}`, el('strong', '', title), text),
            Tools.list('Comparison', [['Same in both', same.join('\n') || 'None'], ['Different', different.join('\n') || 'None'],
                ['Not readable in either', named('unknown').join('\n') || 'None']]));
    });
})();
