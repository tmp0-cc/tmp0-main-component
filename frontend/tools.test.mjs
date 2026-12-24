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
