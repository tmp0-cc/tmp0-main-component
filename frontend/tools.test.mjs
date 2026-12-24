// Checks the privacy tools without a browser: node --test frontend/tools.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { deflateSync } from 'node:zlib';

const STATIC = new URL('../src/main/resources/static/', import.meta.url);
const source = (path) => readFileSync(new URL(path, STATIC), 'utf8');
const require = createRequire(import.meta.url);
const commonJs = (path) => {
    const module = { exports: {} };
    new Function('module', 'exports', 'require', source(path))(module, module.exports, require);
    return module.exports;
};
globalThis.PDFLib = commonJs('vendor/pdf-lib/1.17.1/pdf-lib.min.js');
globalThis.JSZip = commonJs('vendor/jszip/3.10.2/jszip.min.js');
const Inspect = new Function(`${source('js/tools/inspect.js')}; return Inspect;`)();
const Leaks = new Function(`${source('js/tools/leaks.js')}; return Leaks;`)();
const Fingerprint = new Function(`${source('js/tools/fingerprint.js')}; return Fingerprint;`)();
const Stego = new Function(`${source('js/tools/steganography.js')}; return Stego;`)();

const ascii = (text) => Buffer.from(text, 'latin1');
const u16 = (n) => Buffer.from([n >> 8, n & 255]);
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const bytes = (...parts) => new Uint8Array(Buffer.concat(parts));
const labels = (result) => result.items.map((item) => item.label);
const value = (result, label) => result.items.find((item) => item.label === label)?.value;

/** Big-endian EXIF: rotation 6, camera model, GPS 52°30'0" N 13°24'0" E */
function exif() {
    const entry = (tag, type, n, data) => Buffer.concat([u16(tag), u16(type), u32(n), data]);
    const rational = (...n) => Buffer.concat(n.flatMap((v) => [u32(v), u32(1)]));
    const main = 8, gps = main + 2 + 36 + 4, data = gps + 2 + 48 + 4;
    return Buffer.concat([ascii('MM'), u16(42), u32(main),
        u16(3), entry(0x0110, 2, 8, u32(data)), entry(0x0112, 3, 1, Buffer.from([0, 6, 0, 0])), entry(0x8825, 4, 1, u32(gps)), u32(0),
        u16(4), entry(1, 2, 2, ascii('N\0\0\0')), entry(2, 5, 3, u32(data + 8)), entry(3, 2, 2, ascii('E\0\0\0')), entry(4, 5, 3, u32(data + 32)), u32(0),
        ascii('Phone 9\0'), rational(52, 30, 0), rational(13, 24, 0)]);
}
const XMP = '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="r"><rdf:Description xmp:CreatorTool="Editor 1">'
    + '<dc:creator><rdf:Seq><rdf:li>Erika &amp; Max</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>';

const segment = (marker, data) => Buffer.concat([Buffer.from([0xFF, marker]), u16(data.length + 2), data]);
const scan = Buffer.concat([segment(0xDB, Buffer.alloc(65, 1)), segment(0xDA, Buffer.from([1, 1, 0, 0, 63, 0])), Buffer.from([1, 0xFF, 0, 2, 0xFF, 0xD0, 3])]);
export const jpeg = bytes(Buffer.from([0xFF, 0xD8]), segment(0xE0, ascii('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')), segment(0xE1, Buffer.concat([ascii('Exif\0\0'), exif()])),
    segment(0xE1, ascii(`http://ns.adobe.com/xap/1.0/\0${XMP}`)), segment(0xE2, ascii('ICC_PROFILE\0\x01\x01data')), segment(0xE2, ascii('MPF\0data')),
    segment(0xFE, ascii('my comment')), scan, Buffer.from([0xFF, 0xD9]), ascii('motion photo video'));

const chunk = (type, data) => Buffer.concat([u32(data.length), ascii(type), data, u32(0)]);
export const png = bytes(ascii('\x89PNG\r\n\x1a\n'), chunk('IHDR', Buffer.alloc(13, 1)), chunk('gAMA', u32(45455)), chunk('eXIf', exif()),
    chunk('tEXt', ascii('parameters\0a prompt')), chunk('zTXt', Buffer.concat([ascii('Author\0\0'), deflateSync('Erika')])),
    chunk('tIME', Buffer.from([7, 0xEA, 12, 24, 1, 2, 3])), chunk('IDAT', Buffer.alloc(9, 7)), chunk('IEND', Buffer.alloc(0)), ascii('tail'));

const riff = (type, data) => Buffer.concat([ascii(type), u32le(data.length), data, Buffer.alloc(data.length & 1)]);
const webpBody = Buffer.concat([ascii('WEBP'), riff('VP8X', Buffer.from([0x0C, 0, 0, 0, 1, 0, 0, 1, 0, 0])), riff('VP8L', Buffer.alloc(7, 5)),
    riff('EXIF', exif()), riff('XMP ', ascii(XMP))]);
export const webp = bytes(ascii('RIFF'), u32le(webpBody.length), webpBody);

for (const [name, file, expected] of [
    ['JPEG', jpeg, ['GPS position', 'Camera model', 'CreatorTool', 'Author', 'Comment', 'Data after the picture']],
    ['PNG', png, ['GPS position', 'parameters', 'Author', 'Date changed', 'Data after the picture']],
    ['WebP', webp, ['GPS position', 'Camera model', 'Author']]]) {
    test(`${name}: metadata is shown, then gone, and the rotation stays`, async () => {
        const result = await Inspect.metadata(file);
        assert.equal(result.format, name);
        for (const label of expected) assert.ok(labels(result).includes(label), `${label} in ${labels(result)}`);
        assert.equal(value(result, 'GPS position'), '52.500000, 13.400000');
        const again = await Inspect.metadata(result.data);
        assert.deepEqual(again.items, []);
        assert.ok(Inspect.same(again.data, result.data), 'a second run changes nothing');
        assert.ok(Buffer.from(result.data).includes(Buffer.from([0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6])), 'rotation 6');
        for (const secret of ['Phone 9', 'Erika', 'prompt', 'motion']) assert.ok(!Buffer.from(result.data).includes(secret), secret);
    });
}

test('PDF: author, comment names, pictures inside and removed objects are gone, the page stays', async () => {
    const { PDFDocument, PDFName, PDFString, PDFRawStream } = PDFLib;
    const doc = await PDFDocument.create();
    const page = doc.addPage([200, 200]);
    page.drawText('Visible text');
    doc.setAuthor('Erika Musterfrau');
    const { context } = doc;
    page.node.set(PDFName.of('Annots'), context.obj([context.obj({ Type: 'Annot', Subtype: 'Text', Rect: [0, 0, 9, 9],
        T: PDFString.of('Reviewer Max'), Contents: PDFString.of('call +49 170 1234567') })]));
    doc.catalog.set(PDFName.of('Metadata'), context.register(context.stream(XMP, { Type: 'Metadata' })));
    page.node.set(PDFName.of('Img'), context.register(PDFRawStream.of(context.obj({ Type: 'XObject', Subtype: 'Image', Filter: 'DCTDecode' }), jpeg)));
    context.register(context.obj({ Old: PDFString.of('orphaned secret') }));
    const file = await doc.save({ useObjectStreams: false });

    const result = await Inspect.metadata(file);
    assert.equal(value(result, 'Author'), 'Erika Musterfrau');
    assert.equal(value(result, 'Comment author'), 'Reviewer Max');
    assert.ok(labels(result).includes('GPS position (picture inside)'));
    assert.deepEqual((await Inspect.metadata(result.data)).items, []);

    const plain = Buffer.from(await (await PDFDocument.load(result.data, { updateMetadata: false })).save({ useObjectStreams: false }));
    for (const secret of ['Musterfrau', 'Reviewer', 'orphaned', 'Phone 9']) assert.ok(!plain.includes(secret), secret);
    assert.ok(plain.includes('call +49'), 'the comment itself stays');
    assert.equal((await PDFDocument.load(result.data)).getPageCount(), 1);

    const content = await Inspect.pdfContent(file);
    assert.match(content.text, /call \+49/);
    assert.deepEqual(content.hidden.map((entry) => entry.title), ['Comments']);
});

test('Word: names, template path and picture data are gone, text and comments stay', async () => {
    const zip = new JSZip();
    zip.file('[Content_Types].xml', '<Types/>');
    zip.file('docProps/core.xml', '<cp:coreProperties><dc:creator>Erika</dc:creator><cp:lastModifiedBy>Max</cp:lastModifiedBy></cp:coreProperties>');
    zip.file('docProps/app.xml', '<Properties><Company>ACME</Company><TotalTime>12</TotalTime></Properties>');
    zip.file('word/document.xml', '<w:document><w:p w:rsidR="00AB"><w:r><w:t>Mail er</w:t></w:r><w:r><w:t>ika@example.org</w:t></w:r></w:p>'
        + '<w:del w:id="1" w:author="Erika" w:date="2026-01-01T00:00:00Z"><w:r><w:delText>salary</w:delText></w:r></w:del></w:document>');
    zip.file('word/comments.xml', '<w:comments><w:comment w:id="0" w:author="Max" w:initials="MM"><w:p><w:t>Too long</w:t></w:p></w:comment></w:comments>');
    zip.file('word/settings.xml', '<w:settings><w:attachedTemplate r:id="rId1"/></w:settings>');
    zip.file('word/_rels/settings.xml.rels', '<Relationships><Relationship Id="rId1" Type="http://x/attachedTemplate" Target="file:///C:\\Users\\erika\\t.dotx" TargetMode="External"/></Relationships>');
    zip.file('word/media/image1.jpeg', jpeg);
    const file = await zip.generateAsync({ type: 'uint8array' });

    const result = await Inspect.metadata(file);
    assert.equal(result.format, 'Office document');
    for (const label of ['Author', 'Last modified by', 'Company', 'Template', 'Names on comments and changes', 'GPS position (picture inside)']) {
        assert.ok(labels(result).includes(label), label);
    }
    assert.deepEqual((await Inspect.metadata(result.data)).items, []);
    const cleaned = await JSZip.loadAsync(result.data);
    const all = (await Promise.all(Object.values(cleaned.files).filter((f) => !f.dir).map((f) => f.async('string')))).join('');
    for (const secret of ['Erika', 'erika\\', 'Max', 'ACME', 'Phone 9', 'rsidR']) assert.ok(!all.includes(secret), secret);
    for (const kept of ['salary', 'Too long', 'w:author="Author"']) assert.ok(all.includes(kept), kept);

    const content = await Inspect.officeContent(file);
    assert.deepEqual(content.hidden.map((entry) => entry.title), ['Comments', 'Links to local files', 'Tracked changes']);
    assert.deepEqual(Inspect.findInText(content.text).map((finding) => finding.values), [['erika@example.org']]);
});

test('Office: files inside are cleaned too, and what stays is named', async () => {
    const workbook = new JSZip();
    workbook.file('[Content_Types].xml', '<Types/>');
    workbook.file('docProps/core.xml', '<cp:coreProperties><dc:creator>Erika</dc:creator></cp:coreProperties>');
    workbook.file('xl/externalLinks/_rels/externalLink1.xml.rels', '<Relationships><Relationship Id="rId1" Type="http://x/externalLinkPath" Target="file:///C:\\Users\\erika\\pay.xlsx" TargetMode="External"/></Relationships>');
    const zip = new JSZip();
    zip.file('[Content_Types].xml', '<Types/>');
    zip.file('word/embeddings/sheet.xlsx', await workbook.generateAsync({ type: 'uint8array' }));
    zip.file('word/embeddings/oleObject1.bin', 'old');
    const result = await Inspect.metadata(await zip.generateAsync({ type: 'uint8array' }));
    assert.equal(value(result, 'Author (document inside)'), 'Erika');
    const again = await Inspect.metadata(result.data);
    assert.deepEqual(again.items, []);
    assert.deepEqual(again.kept, ['A link to file:///C:\\Users\\erika\\pay.xlsx', 'Embedded files that could not be read, with whatever they contain']);
    const inner = await (await JSZip.loadAsync(result.data)).file('word/embeddings/sheet.xlsx').async('uint8array');
    assert.ok(!(await (await JSZip.loadAsync(inner)).file('docProps/core.xml').async('string')).includes('Erika'));
    const scanned = await Inspect.officeContent(await workbook.generateAsync({ type: 'uint8array' }));
    assert.deepEqual(scanned.hidden.map((entry) => entry.title), ['Links to local files']);
});

test('OpenDocument: stays a valid package', async () => {
    const zip = new JSZip();
    zip.file('mimetype', 'application/vnd.oasis.opendocument.text', { compression: 'STORE' });
    zip.file('meta.xml', '<office:document-meta><office:meta><meta:initial-creator>Erika</meta:initial-creator></office:meta></office:document-meta>');
    zip.file('Object 1/meta.xml', '<office:document-meta><office:meta><dc:creator>Max</dc:creator></office:meta></office:document-meta>');
    zip.file('content.xml', '<office:document-content><text:p>Hello</text:p></office:document-content>');
    const result = await Inspect.metadata(await zip.generateAsync({ type: 'uint8array' }));
    assert.equal(value(result, 'First author'), 'Erika');
    assert.equal(value(result, 'Author'), 'Max');
    assert.deepEqual((await Inspect.metadata(result.data)).items, []);
    assert.equal(Buffer.from(result.data).toString('latin1', 30, 77), 'mimetypeapplication/vnd.oasis.opendocument.text'); // first and uncompressed
});

test('files that cannot be handled are refused, not passed as clean', async () => {
    await assert.rejects(Inspect.metadata(bytes(ascii('hello'))), { message: 'unsupported' });
    await assert.rejects(Inspect.metadata(jpeg.subarray(0, 60)), { message: 'damaged' });
    await assert.rejects(Inspect.metadata(png.subarray(0, 60)), { message: 'damaged' });
    await assert.rejects(Inspect.metadata(await new JSZip().file('a.txt', 'x').generateAsync({ type: 'uint8array' })), { message: 'zip' });
});

test('scanner finds what it should and leaves lookalikes alone', () => {
    const titles = (text) => Inspect.findInText(text).map((finding) => finding.title);
    for (const [text, title] of [
        ['IBAN DE89 3704 0044 0532 0130 00, BIC COBADEFF', 'Bank account (IBAN)'], ['AT61 1904 3002 3457 3201 BANK', 'Bank account (IBAN)'],
        ['card 4111 1111 1111 1111.', 'Payment card'], ['+49 (0)170 1234567', 'Phone number'], ['Tel. 0221 1234567', 'Phone number'], ['Tel. 030/1234567', 'Phone number'],
        ['geb. am 01.02.1990', 'Date of birth'], ['Date of birth: 1990-02-01', 'Date of birth'],
        ['-----BEGIN OPENSSH PRIVATE KEY-----', 'Private key'], ['AKIAIOSFODNN7EXAMPLE', 'Access key or token'],
        ['Passwort: hunter22', 'Password'], ['"api_key": "abcd1234"', 'Password'], ['postgres://me:secret@db/x', 'Password in a link'],
        ['C:\\Users\\erika\\x.txt', 'User name in a file path'], ['from 203.0.113.7 port', 'IP address']]) {
        assert.ok(titles(text).includes(title), `${title} in: ${text}`);
    }
    assert.deepEqual(titles('DE89 3704 0044 0532 0130 01, order 4111 1111 1111 1112, version 1.2.3, 24.12.2026, 2026-12-24 10:30, 1234567890, 127.0.0.1'), []);
    assert.ok(!JSON.stringify(Inspect.findInText('Passwort: hunter22')).includes('hunter22'), 'secrets are not shown in full');
    const start = Date.now();
    for (const c of ['a', '1', 'A', ' ', '-', 'a.', '1 ', 'x:', 'a@']) Inspect.findInText(c.repeat(200000 / c.length));
    assert.ok(Date.now() - start < 10000, `slow: ${Date.now() - start} ms`);
});

test('hashes match those of Node and the published BLAKE3 vector', async () => {
    const wasm = ['sha256', 'sha512', 'sha3', 'blake3'].reduce((all, name) => Object.assign(all, commonJs(`vendor/hash-wasm/4.13.0/${name}.umd.min.js`)), {});
    const text = 'tmp0 äöü'.repeat(1000);
    const hash = async (hasher) => (await hasher).init().update(text).digest('hex');
    assert.equal(await hash(wasm.createSHA256()), createHash('sha256').update(text).digest('hex'));
    assert.equal(await hash(wasm.createSHA512()), createHash('sha512').update(text).digest('hex'));
    assert.equal(await hash(wasm.createSHA3(256)), createHash('sha3-256').update(text).digest('hex'));
    assert.equal(await hash(wasm.createSHA3(512)), createHash('sha3-512').update(text).digest('hex'));
    assert.equal((await wasm.createBLAKE3()).digest('hex'), 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262');
});

test('WebRTC: an address that cannot be compared is never reported as safe', () => {
    const judge = (seen, ...list) => Leaks.judge(list.map((entry) => ({ type: entry[0], address: entry[1] })), seen).verdict;
    const hidden = ['host', 'a1b2.local'];
    assert.equal(judge('203.0.113.5', hidden, ['srflx', '203.0.113.5']), 'same');
    assert.equal(judge('203.0.113.5', hidden, ['srflx', '198.51.100.7']), 'different');
    assert.equal(judge('203.0.113.5', ['host', '192.168.0.9'], ['srflx', '203.0.113.5']), 'local');
    assert.equal(judge('203.0.113.5', hidden, ['srflx', '203.0.113.5'], ['srflx', '2001:db8::1']), 'compare');
    assert.equal(judge(null, hidden, ['srflx', '203.0.113.5']), 'compare');
    assert.equal(judge('127.0.0.1', hidden, ['srflx', '203.0.113.5']), 'compare');
    assert.equal(judge('203.0.113.5', hidden), 'untested');
    assert.equal(judge('203.0.113.5'), 'untested');
    assert.equal(judge('2001:db8:1:2::/64', ['srflx', '2001:0db8:1:2:aaaa::7']), 'same');
    assert.equal(judge('2001:db8:1:0::/64', ['srflx', '2001:db8:1::7']), 'same');
    assert.equal(judge('2001:db8:1:2::/64', ['srflx', '2001:db8:1:3::7']), 'different');
    assert.deepEqual(['172.15.0.1', '172.16.0.1', '100.64.0.1', '100.128.0.1', 'fd00::1', 'fe80::1', '2a01::1'].map(Leaks.isLocal),
        [false, true, true, false, true, true, false]);
});

test('WebRTC: candidate lines give up related addresses, and hardware addresses are recognised', () => {
    const line = (tail) => `candidate:1 1 UDP 2122 ${tail}`;
    assert.deepEqual(Leaks.parse(line('203.0.113.7 5000 typ srflx raddr 192.168.1.5 rport 6000')).map((c) => [c.address, c.type, c.port]),
        [['203.0.113.7', 'srflx', '5000'], ['192.168.1.5', 'raddr', '6000']]);
    assert.equal(Leaks.parse(line('203.0.113.7 5000 typ srflx raddr 0.0.0.0 rport 0')).length, 1);
    assert.deepEqual(Leaks.parse('candidate:broken'), []);
    assert.equal(Leaks.mac('2001:db8::211:22ff:fe33:4455'), '00:11:22:33:44:55');
    assert.equal(Leaks.mac('2001:db8::1'), null);
    assert.equal(Leaks.mac('192.168.1.5'), null);
    assert.match(Leaks.describe('100.64.0.1'), /provider/);
    assert.equal(Leaks.describe('100.1.0.1'), 'public IPv4');
});

test('WebRTC: two tests are compared without false comfort', () => {
    const verdict = (a, b) => Leaks.compare({ found: a[0], seen: a[1] }, { found: b[0], seen: b[1] }).verdict;
    const home = '203.0.113.7', vpn = '198.51.100.9', home6 = '2001:db8:1:2::5';
    assert.equal(verdict([[home], home], [[vpn], vpn]), 'clean');
    assert.equal(verdict([[home], home], [[vpn, home], vpn]), 'leak');
    assert.equal(verdict([[vpn, home], vpn], [[home], home]), 'leak');
    assert.equal(verdict([[home, home6], home], [[vpn, '2001:db8:1:2::9'], vpn]), 'leak'); // same network, new address
    assert.equal(verdict([[], home], [[home], vpn]), 'leak');
    assert.equal(verdict([[home], home], [[home], home]), 'unchanged');
    assert.equal(verdict([[home, home6], home], [[home, home6], '2001:db8:1:2::/64']), 'unclear');
    assert.equal(verdict([[home], home], [[], vpn]), 'untested');
    assert.equal(verdict([[home], null], [[vpn], vpn]), 'unknown');
});

test('fingerprint: honest browsers have no contradictions, faked ones do', () => {
    const windows = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', mac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)';
    const found = (facts) => Fingerprint.contradictions(facts).map(([name]) => name);
    assert.deepEqual(found({ userAgent: windows, platform: 'Win32', hintPlatform: 'Windows', language: 'de', languages: ['de', 'en'], offset: -60, zoneOffset: -60, patched: [] }), []);
    assert.deepEqual(found({ userAgent: 'Mozilla/5.0 (Linux; Android 10; K)', platform: 'Linux armv81', hintPlatform: 'Android' }), []);
    assert.deepEqual(found({ userAgent: 'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)', platform: 'Linux x86_64', hintPlatform: 'Chrome OS' }), []);
    assert.deepEqual(found({ userAgent: mac, platform: 'iPad' }), []);
    assert.deepEqual(found({ userAgent: mac, platform: 'Win32', hintPlatform: 'Windows', language: 'en', languages: ['de'], offset: 0, zoneOffset: -60, automated: true, patched: ['sound'] }),
        ['System', 'System details', 'Language', 'Time zone', 'Remote control', 'Replaced functions']);
});

test('fingerprint: codes are compared trait by trait', () => {
    const code = Fingerprint.code(['aaaa1', 'bbbb1', '', '']);
    assert.equal(code, 'fp2-aaaabbbb--------');
    assert.deepEqual(Fingerprint.compare(` ${code}\n`, 'fp2-aaaacccc----dddd'), ['same', 'different', 'unknown', 'different']);
    for (const wrong of ['', 'hello', 'fp2-', 'fp2-aaaa', 'fp1-aaaabbbb--------']) assert.equal(Fingerprint.compare(wrong, code), null);
});

// The real key derivation takes seconds and is checked in the browser; here only its inputs matter
globalThis.E2ECrypto = {};
globalThis.argon2 = { ArgonType: {}, hash: async ({ pass, salt }) => ({ hash: new Uint8Array(createHash('sha512').update(pass).update(salt).digest()).slice(0, 48) }) };
const wav = (bits, samples) => {
    const data = Buffer.alloc(samples * bits / 8, 0x7F);
    const format = Buffer.concat([u32le(0x00010001), u32le(8000), u32le(8000 * bits / 8), Buffer.from([bits / 8, 0, bits, 0])]);
    const body = Buffer.concat([ascii('WAVE'), riff('fmt ', format), riff('LIST', ascii('odd')), riff('data', data)]);
    return bytes(ascii('RIFF'), u32le(body.length), body);
};

test('steganography: pictures and sound give back what was hidden, filled to the last byte', async () => {
    const picture = Uint8ClampedArray.from({ length: 900 * 4 }, (_, i) => (i % 4 === 3 ? (i % 28 === 3 ? 90 : 255) : [0, 255, 128, 77][i % 5 % 4]));
    const before = picture.slice();
    for (const [name, carrier] of [['picture', Stego.pixels(picture)], ...[8, 16, 24].map((bits) => [`WAV ${bits}`, Stego.samples(wav(bits, 3001))])]) {
        const content = new Uint8Array(Stego.capacity(carrier)).map((_, i) => i * 7);
        const sealed = await Stego.seal(content, 'pw');
        Stego.embed(carrier, sealed);
        assert.deepEqual(await Stego.extract(carrier, 'pw'), content, name);
        assert.equal(await Stego.extract(carrier, 'other'), null, name);
        assert.throws(() => Stego.embed({ ...carrier, slots: carrier.slots - 8 }, sealed), /capacity/);
    }
    picture.forEach((value, i) => assert.ok(Math.abs(value - before[i]) <= (i % 4 === 3 || before[i | 3] !== 255 ? 0 : 1)));
    assert.equal(await Stego.extract(Stego.pixels(new Uint8ClampedArray(40).fill(255)), 'pw'), null);
});

test('steganography: samples change by one step at most, also at the limits', () => {
    for (const [value, allowed] of [[32767, [32766]], [-32768, [-32767]], [255, [254, 256]], [-1, [-2, 0]]]) {
        const file = wav(16, 1);
        const view = new DataView(file.buffer, file.length - 2);
        view.setInt16(0, value, true);
        Stego.samples(file).set(0, (value & 1) ^ 1);
        assert.ok(allowed.includes(view.getInt16(0, true)), String(value));
    }
    assert.equal(Stego.samples(ascii('no sound at all')), null);
});

test('steganography: attached data is found again and the file stays valid', async () => {
    const pdf = await PDFLib.PDFDocument.create();
    pdf.addPage();
    const video = bytes(u32(16), ascii('ftypisom'), u32(0));
    const content = new Uint8Array(5000).map((_, i) => i * 13);
    for (const [file, kind] of [[jpeg, 'jpeg'], [await pdf.save({ useObjectStreams: false }), 'pdf'], [video, 'video']]) {
        assert.equal(Stego.kind(file), kind);
        assert.equal(await Stego.detach(file, kind, 'pw'), null);
        const result = Stego.attach(file, kind, await Stego.seal(content, 'pw'));
        assert.deepEqual(result.slice(0, file.length), new Uint8Array(file));
        assert.deepEqual(await Stego.detach(result, kind, 'pw'), content, kind);
        assert.equal(await Stego.detach(result, kind, 'other'), null);
        if (kind === 'pdf') assert.match(Buffer.from(result.slice(-40)).toString('latin1'), /startxref\s+\d+\s+%%EOF\s*$/);
        if (kind === 'video') assert.equal(new DataView(result.buffer).getUint32(16), result.length - 16);
    }
});

test('steganography: text and several files survive, and a key file changes the secret', async () => {
    const files = [{ name: 'Straße 🙂.bin', data: Uint8Array.of(0, 255, 7) }, { name: 'empty', data: new Uint8Array(0) }, { name: 'long', data: new Uint8Array(9000) }];
    const packed = await Stego.pack('Grüße\n', files);
    assert.ok(packed.length < 500);
    const { text, files: out } = await Stego.unpack(packed);
    assert.equal(text, 'Grüße\n');
    assert.deepEqual(out.map(({ name, data }) => [name, [...data]]), files.map(({ name, data }) => [name, [...data]]));
    assert.deepEqual(await Stego.unpack(await Stego.pack('a', [])), { text: 'a', files: [] });
    const secrets = await Promise.all([['pw'], ['pw', Uint8Array.of(1)], ['pw', Uint8Array.of(2)], ['', Uint8Array.of(1)]].map((parts) => Stego.secret(...parts)));
    assert.equal(new Set(secrets).size, 4);
});
