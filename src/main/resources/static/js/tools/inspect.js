/*
 * Finds and removes metadata, and finds personal data in text. Works on bytes and strings only,
 * without the page, so that frontend/tools.test.mjs can run it.
 *
 * The image part follows util/ImageMetadataStripper.java and must keep the same blocks: what a
 * decoder needs stays and is copied unchanged, everything else goes, known or not.
 */
const Inspect = (() => {
    /** One character per byte. TextDecoder('latin1') is really Windows-1252 and changes 80 to 9F. */
    const latin1 = (bytes) => {
        let text = '';
        for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode(...bytes.subarray(i, i + 32768));
        return text;
    };
    const utf8 = (bytes) => new TextDecoder().decode(bytes);
    const bytesOf = (text) => Uint8Array.from(text, (c) => c.charCodeAt(0));
    const viewOf = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const startsWith = (bytes, text) => bytes.length >= text.length && latin1(bytes.subarray(0, text.length)) === text;
    const same = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

    function join(parts) {
        const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
        let at = 0;
        for (const part of parts) {
            out.set(part, at);
            at += part.length;
        }
        return out;
    }

    class Unreadable extends Error {}

    function formatOf(b) {
        if (b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return 'JPEG';
        if (startsWith(b, '\x89PNG\r\n\x1a\n')) return 'PNG';
        if (startsWith(b, 'RIFF') && latin1(b.subarray(8, 12)) === 'WEBP') return 'WebP';
        if (latin1(b.subarray(0, 1024)).includes('%PDF-')) return 'PDF';
        if (startsWith(b, 'PK\x03\x04')) return 'ZIP';
        return null;
    }

    // ---------- Which group a named value belongs to ----------

    function groupOf(name) {
        if (/gps|location|city|country|state|latitude|longitude/i.test(name)) return 'location';
        if (/creator ?tool|software|producer|application|generator|template|^creator$/i.test(name)) return 'software';
        if (/creator|author|artist|owner|by-?line|credit|copyright|rights|company|manager|modified ?by|person|contact|printed-by/i.test(name)) return 'people';
        if (/date|time|created|modified|printed$/i.test(name)) return 'dates';
        if (/make|model|serial|lens|device|camera/i.test(name)) return 'device';
        return 'other';
    }

    const item = (label, value, group) => ({ label, value: String(value).trim().slice(0, 400), group: group || groupOf(label) });

    // ---------- EXIF: a small TIFF file with directories of 12-byte entries ----------

    const EXIF_TAGS = {
        0x010E: 'Description', 0x010F: 'Camera make', 0x0110: 'Camera model', 0x0131: 'Software', 0x0132: 'Date changed',
        0x013B: 'Artist', 0x013C: 'Device', 0x8298: 'Copyright', 0x9003: 'Date taken', 0x9004: 'Date digitised',
        0x9010: 'Time zone', 0x9011: 'Time zone', 0x9012: 'Time zone', 0x9286: 'Comment', 0xA420: 'Image ID',
        0xA430: 'Camera owner', 0xA431: 'Camera serial number', 0xA433: 'Lens make', 0xA434: 'Lens model',
        0xA435: 'Lens serial number', 0x9C9B: 'Title', 0x9C9C: 'Comment', 0x9C9D: 'Author', 0x9C9E: 'Keywords', 0x9C9F: 'Subject',
    };
    const SIZES = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 };

    function readExif(tiff) {
        const view = viewOf(tiff);
        if (tiff.length < 14) return [];
        const little = tiff[0] === 0x49;
        if (view.getUint16(2, little) !== 42) return [];

        const directory = (offset) => {
            const tags = new Map();
            if (!offset || offset + 2 > tiff.length) return { tags, next: 0 };
            const count = view.getUint16(offset, little);
            let at = offset + 2;
            for (let i = 0; i < count && at + 12 <= tiff.length; i++, at += 12) {
                const type = view.getUint16(at + 2, little);
                const n = view.getUint32(at + 4, little);
                const size = (SIZES[type] || 1) * n;
                const start = size <= 4 ? at + 8 : view.getUint32(at + 8, little);
                if (start + size <= tiff.length) tags.set(view.getUint16(at, little), { type, n, start, size });
            }
            return { tags, next: at + 4 <= tiff.length ? view.getUint32(at, little) : 0 };
        };
        const text = ({ start, size }, tag) => {
            const raw = tiff.subarray(start, start + size);
            if (tag >= 0x9C9B && tag <= 0x9C9F) return new TextDecoder('utf-16le').decode(raw).replace(/\0/g, '');
            if (tag === 0x9286) {
                return (startsWith(raw, 'UNICODE') ? new TextDecoder(little ? 'utf-16le' : 'utf-16be').decode(raw.subarray(8))
                    : utf8(raw.subarray(8))).replace(/\0/g, '');
            }
            return utf8(raw).replace(/\0/g, '');
        };
        const long = (entry) => (entry ? (entry.type === 3 ? view.getUint16(entry.start, little) : view.getUint32(entry.start, little)) : 0);
        const rationals = ({ start, n }) => Array.from({ length: n }, (_, i) =>
            view.getUint32(start + i * 8, little) / (view.getUint32(start + i * 8 + 4, little) || 1));

        const main = directory(view.getUint32(4, little));
        const camera = directory(long(main.tags.get(0x8769)));
        const gps = directory(long(main.tags.get(0x8825)));
        const items = [];
        let others = 0;
        for (const [tag, entry] of [...main.tags, ...camera.tags]) {
            if (EXIF_TAGS[tag]) {
                const value = text(entry, tag);
                if (value.trim()) items.push(item(EXIF_TAGS[tag], value));
            } else if (tag === 0x927C) {
                items.push(item('Maker notes', `${entry.size} bytes in the camera maker's own format`, 'device'));
            } else if (![0x0112, 0x8769, 0x8825].includes(tag)) { // the rotation stays, pointers say nothing
                others++;
            }
        }
        const [lat, lon] = [gps.tags.get(2), gps.tags.get(4)];
        if (lat && lon && lat.type === 5 && lon.type === 5 && lat.n === 3 && lon.n === 3) {
            const degrees = (entry, ref, negative) => {
                const [d, m, s] = rationals(entry);
                return (d + m / 60 + s / 3600) * (ref && text(ref).startsWith(negative) ? -1 : 1);
            };
            items.unshift(item('GPS position', `${degrees(lat, gps.tags.get(1), 'S').toFixed(6)}, ${degrees(lon, gps.tags.get(3), 'W').toFixed(6)}`));
        } else if (gps.tags.size) {
            items.unshift(item('GPS data', `${gps.tags.size} values`));
        }
        if (others) items.push(item('Camera settings', `${others} more values, such as exposure and resolution`, 'other'));
        if (directory(main.next).tags.size) items.push(item('Preview image', 'A small copy that can show the picture as it was before editing', 'other'));
        return items;
    }

    /** The rotation 1 to 8, or 0 if there is none or the data is not readable. */
    function orientationOf(tiff) {
        if (tiff.length < 14) return 0;
        const order = latin1(tiff.subarray(0, 2));
        if (order !== 'II' && order !== 'MM') return 0;
        const little = order === 'II';
        const view = viewOf(tiff);
        const directory = view.getUint32(4, little);
        if (view.getUint16(2, little) !== 42 || directory < 8 || directory > tiff.length - 2) return 0;
        const count = view.getUint16(directory, little);
        for (let i = 0, at = directory + 2; i < count && at + 12 <= tiff.length; i++, at += 12) {
            if (view.getUint16(at, little) === 0x0112) {
                if (view.getUint16(at + 2, little) !== 3 || view.getUint32(at + 4, little) !== 1) return 0;
                const orientation = view.getUint16(at + 8, little);
                return orientation >= 1 && orientation <= 8 ? orientation : 0;
            }
        }
        return 0;
    }

    /** EXIF data that says nothing but how the picture is to be turned. */
    const orientationTiff = (orientation) => new Uint8Array([
        0x4D, 0x4D, 0, 42, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0, 0, 0, 0, 0]);

    // ---------- XML: XMP and the property files of documents ----------

    const unescapeXml = (text) => text.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(lt|gt|quot|apos|amp));/gi, (_, hex, dec, name) =>
        (name ? { lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' }[name.toLowerCase()]
            : String.fromCodePoint(Math.min(parseInt(hex || dec, hex ? 16 : 10), 0x10FFFF))));

    function readXmp(xml) {
        const items = [];
        const add = (name, value) => {
            if (value.trim()) items.push(item(name, unescapeXml(value)));
        };
        for (const [, prefix, name, value] of xml.matchAll(/\s([\w-]+):([\w-]+)="([^"]*)"/g)) {
            if (!['xmlns', 'rdf', 'xml', 'x'].includes(prefix)) add(name, value);
        }
        for (const [, prefix, name, value] of xml.matchAll(/<([\w-]+):([\w-]+)(?:\s[^>]*)?>([^<]+)<\/\1:\2>/g)) {
            if (prefix !== 'rdf') add(name, value);
        }
        for (const [, , name, , list] of xml.matchAll(/<([\w-]+):([\w-]+)(?:\s[^>]*)?>\s*<rdf:(Seq|Bag|Alt)>([\s\S]*?)<\/rdf:\3>/g)) {
            add(name === 'creator' ? 'Author' : name,
                [...list.matchAll(/<rdf:li[^>]*>([^<]+)<\/rdf:li>/g)].map((match) => match[1]).join(', '));
        }
        return items.length ? items : [item('XMP data', `${xml.length} characters`, 'other')];
    }

    // ---------- JPEG: FF D8, then segments "FF marker, length, payload" ----------

    const XMP_HEADER = 'http://ns.adobe.com/xap/1.0/\0';
    const IPTC_FIELDS = { 5: 'Title', 25: 'Keyword', 55: 'Date created', 80: 'Author', 85: 'Author position', 90: 'City', 92: 'Location',
        95: 'State', 101: 'Country', 105: 'Headline', 110: 'Credit', 115: 'Source', 116: 'Copyright', 118: 'Contact', 120: 'Caption', 122: 'Caption author' };

    function readIptc(data) {
        const items = [];
        for (let at = 0; at + 5 <= data.length; at++) {
            if (data[at] !== 0x1C || data[at + 1] !== 2) continue;
            const length = data[at + 3] << 8 | data[at + 4];
            const label = IPTC_FIELDS[data[at + 2]];
            if (at + 5 + length > data.length) continue;
            if (label && length) items.push(item(label, utf8(data.subarray(at + 5, at + 5 + length))));
            at += 4 + length;
        }
        return items.length ? items : [item('Photoshop data', `${data.length} bytes`, 'other')];
    }

    /** Compressed image data runs until an FF that is followed by neither 00 nor D0 to D7. */
    function endOfScan(b, at) {
        while (at < b.length) {
            if (b[at] !== 0xFF) at++;
            else if (at + 1 >= b.length) return b.length;
            else if (b[at + 1] === 0 || (b[at + 1] >= 0xD0 && b[at + 1] <= 0xD7)) at += 2;
            else if (b[at + 1] === 0xFF) at++;
            else return at;
        }
        return b.length;
    }

    /** Returns the picture without metadata, and what was left out. */
    function jpeg(b) {
        const out = [b.subarray(0, 2)];
        const items = [];
        let rotated = false;
        let at = 2;
        const bad = () => new Unreadable('damaged');
        while (at < b.length) {
            if (b[at] !== 0xFF) throw bad();
            while (at < b.length && b[at] === 0xFF) at++;
            if (at >= b.length) throw bad();
            const marker = b[at++];
            if (marker === 0xD9) {
                out.push(new Uint8Array([0xFF, 0xD9]));
                if (at < b.length) items.push(item('Data after the picture', `${b.length - at} bytes, for example the video of a motion photo`, 'other'));
                break;
            }
            if (marker === 0 || marker === 0xD8) throw bad();
            if (marker === 1 || (marker >= 0xD0 && marker <= 0xD7)) {
                out.push(new Uint8Array([0xFF, marker]));
                continue;
            }
            const length = b[at] << 8 | b[at + 1];
            if (at + 2 > b.length || length < 2 || at + length > b.length) throw bad();
            const payload = b.subarray(at + 2, at + length);
            const isApp = (n, id) => marker === 0xE0 + n && startsWith(payload, id);

            if (isApp(0, 'JFIF\0') && payload.length > 14) {
                out.push(new Uint8Array([0xFF, 0xE0, 0, 16]), payload.slice(0, 12), new Uint8Array(2));
                items.push(item('Preview image', 'A small copy inside the header', 'other'));
            } else if (marker === 0xFE) {
                items.push(item('Comment', utf8(payload)));
            } else if (marker < 0xE0 || marker > 0xEF || isApp(0, 'JFIF\0') || isApp(2, 'ICC_PROFILE\0') || isApp(14, 'Adobe')) {
                out.push(new Uint8Array([0xFF, marker]), b.subarray(at, at + length));
            } else if (isApp(1, 'Exif\0\0')) {
                const tiff = payload.subarray(6);
                items.push(...safely(() => readExif(tiff), 'EXIF data', tiff));
                const orientation = rotated ? 0 : orientationOf(tiff);
                if (orientation > 1) {
                    out.push(new Uint8Array([0xFF, 0xE1, 0, 34]), bytesOf('Exif\0\0'), orientationTiff(orientation));
                    rotated = true;
                }
            } else if (isApp(1, XMP_HEADER)) {
                items.push(...readXmp(utf8(payload.subarray(XMP_HEADER.length))));
            } else if (marker === 0xED) {
                items.push(...readIptc(payload));
            } else if (marker === 0xEB) {
                items.push(item('Content credentials', `${payload.length} bytes about origin and editing`, 'other'));
            } else {
                items.push(item('Other embedded data', `${payload.length} bytes`, 'other'));
            }
            at += length;
            if (marker === 0xDA) {
                const end = endOfScan(b, at);
                out.push(b.subarray(at, end));
                at = end;
            }
        }
        return { data: join(out), items };
    }

    const safely = (read, label, data) => {
        try {
            return read();
        } catch (e) { // damaged metadata is removed all the same
            return [item(label, `${data.length} bytes`, 'other')];
        }
    };

    // ---------- PNG: signature, then chunks "length, type, data, CRC" ----------

    const PNG_KEPT = new Set(['tRNS', 'gAMA', 'cHRM', 'sRGB', 'iCCP', 'cICP', 'mDCV', 'cLLI', 'sBIT', 'bKGD', 'hIST', 'pHYs', 'sPLT',
        'sTER', 'oFFs', 'pCAL', 'sCAL', 'acTL', 'fcTL', 'fdAT']);

    function crc32(bytes) {
        let crc = -1;
        for (const byte of bytes) {
            crc ^= byte;
            for (let i = 0; i < 8; i++) crc = crc >>> 1 ^ (crc & 1 ? 0xEDB88320 : 0);
        }
        return (crc ^ -1) >>> 0;
    }

    const inflate = async (data) => new Uint8Array(await new Response(
        new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer());

    async function readPngText(type, data) {
        const end = data.indexOf(0);
        const key = latin1(data.subarray(0, end));
        let value = data.subarray(end + 1);
        let decode = latin1;
        let compressed = type === 'zTXt';
        if (compressed) {
            value = value.subarray(1);
        } else if (type === 'iTXt') {
            compressed = value[0] === 1;
            value = value.subarray(2);
            value = value.subarray(value.indexOf(0) + 1); // language
            value = value.subarray(value.indexOf(0) + 1); // translated keyword
            decode = utf8;
        }
        const text = decode(compressed ? await inflate(value) : value);
        return key === 'XML:com.adobe.xmp' ? readXmp(text) : [item(key || 'Text', text)];
    }

    async function png(b) {
        const view = viewOf(b);
        const out = [b.subarray(0, 8)];
        const items = [];
        let rotated = false;
        let at = 8;
        while (at < b.length) {
            const length = at + 12 <= b.length ? view.getUint32(at) : Infinity;
            if (length > b.length - at - 12) throw new Unreadable('damaged');
            const type = latin1(b.subarray(at + 4, at + 8));
            if (at === 8 && type !== 'IHDR') throw new Unreadable('damaged');
            const data = b.subarray(at + 8, at + 8 + length);
            if (!(b[at + 4] & 0x20) || PNG_KEPT.has(type)) {
                out.push(b.subarray(at, at + 12 + length));
            } else if (type === 'eXIf') {
                items.push(...safely(() => readExif(data), 'EXIF data', data));
                const orientation = rotated ? 0 : orientationOf(data);
                if (orientation > 1) {
                    const body = join([bytesOf('eXIf'), orientationTiff(orientation)]);
                    const chunk = new Uint8Array(body.length + 8);
                    viewOf(chunk).setUint32(0, 26);
                    chunk.set(body, 4);
                    viewOf(chunk).setUint32(4 + body.length, crc32(body));
                    out.push(chunk);
                    rotated = true;
                }
            } else if (['tEXt', 'zTXt', 'iTXt'].includes(type)) {
                try {
                    items.push(...await readPngText(type, data));
                } catch (e) {
                    items.push(item('Text', `${length} bytes`, 'other'));
                }
            } else if (type === 'tIME' && length === 7) {
                const pad = (n) => String(n).padStart(2, '0');
                items.push(item('Date changed', `${view.getUint16(at + 8)}-${pad(data[2])}-${pad(data[3])} ${pad(data[4])}:${pad(data[5])}:${pad(data[6])}`));
            } else {
                items.push(item(type === 'caBX' ? 'Content credentials' : 'Other embedded data', `${length} bytes`, 'other'));
            }
            at += 12 + length;
            if (type === 'IEND') {
                if (at < b.length) items.push(item('Data after the picture', `${b.length - at} bytes`, 'other'));
                break;
            }
        }
        return { data: join(out), items };
    }

    // ---------- WebP: "RIFF", size, "WEBP", then chunks padded to even length ----------

    const WEBP_KEPT = new Set(['VP8X', 'VP8 ', 'VP8L', 'ALPH', 'ANIM', 'ANMF', 'ICCP']);

    function webp(b) {
        const view = viewOf(b);
        const limit = view.getUint32(4, true) + 8;
        if (limit < 12 || limit > b.length) throw new Unreadable('damaged');
        const out = [b.slice(0, 12)];
        const items = [];
        let flags = null;
        let rotated = false;
        let at = 12;
        while (at < limit) {
            const length = at + 8 <= limit ? view.getUint32(at + 4, true) : Infinity;
            if (length > limit - at - 8) throw new Unreadable('damaged');
            const type = latin1(b.subarray(at, at + 4));
            const data = b.subarray(at + 8, at + 8 + length);
            if (WEBP_KEPT.has(type)) {
                const chunk = b.slice(at, at + 8 + length);
                if (type === 'VP8X' && length >= 10 && !flags) flags = chunk;
                out.push(chunk);
                if (length & 1) out.push(new Uint8Array(1));
            } else if (type === 'EXIF') {
                const tiff = startsWith(data, 'Exif\0\0') ? data.subarray(6) : data;
                items.push(...safely(() => readExif(tiff), 'EXIF data', tiff));
                const orientation = rotated ? 0 : orientationOf(tiff);
                if (orientation > 1) {
                    out.push(bytesOf('EXIF'), new Uint8Array([26, 0, 0, 0]), orientationTiff(orientation));
                    rotated = true;
                }
            } else if (type === 'XMP ') {
                items.push(...readXmp(utf8(data)));
            } else {
                items.push(item(type === 'C2PA' ? 'Content credentials' : 'Other embedded data', `${length} bytes`, 'other'));
            }
            at += 8 + length + (length & 1);
        }
        if (limit < b.length) items.push(item('Data after the picture', `${b.length - limit} bytes`, 'other'));
        if (flags && items.length) flags[8] = flags[8] & ~0x0C | (rotated ? 0x08 : 0);
        const data = join(out);
        viewOf(data).setUint32(4, data.length - 8, true);
        return { data, items };
    }

    const IMAGES = { JPEG: jpeg, PNG: png, WebP: webp };

    /** Metadata of pictures inside a document; damaged pictures are left alone. */
    async function innerImage(bytes) {
        const read = IMAGES[formatOf(bytes)];
        if (!read) return null;
        try {
            const result = await read(bytes);
            return result.items.length ? result : null;
        } catch (e) {
            return null;
        }
    }

    const inside = (what) => ({ label, value, group }) => ({ label: `${label} (${what} inside)`, value, group });
    const inPicture = inside('picture');

    // ---------- PDF ----------

    async function openPdf(b) {
        try {
            return await PDFLib.PDFDocument.load(b, { updateMetadata: false });
        } catch (e) {
            throw new Unreadable(e instanceof PDFLib.EncryptedPDFError || /encrypted/i.test(e.message) ? 'encrypted' : 'damaged');
        }
    }

    /** Calls visit for every dictionary, also those inside others. */
    function eachDict(context, visit) {
        const walk = (object) => {
            if (object instanceof PDFLib.PDFArray) object.asArray().forEach(walk);
            const dict = object instanceof PDFLib.PDFStream ? object.dict : object;
            if (dict instanceof PDFLib.PDFDict) {
                visit(dict);
                dict.values().forEach(walk);
            }
        };
        context.enumerateIndirectObjects().forEach(([, object]) => walk(object));
    }

    const pdfName = (name) => PDFLib.PDFName.of(name);

    function pdfText(dict, key) {
        const value = dict.lookup(pdfName(key));
        if (!(value instanceof PDFLib.PDFString || value instanceof PDFLib.PDFHexString)) return '';
        try {
            return value.decodeText();
        } catch (e) {
            return '';
        }
    }

    const nameIn = (dict, key) => {
        const value = dict.lookup(pdfName(key));
        return value instanceof PDFLib.PDFName ? value.decodeText() : '';
    };
    const isComment = (dict) => dict.has(pdfName('Rect')) && dict.has(pdfName('Subtype')) && !['Widget', 'Link'].includes(nameIn(dict, 'Subtype'));

    async function pdf(b) {
        const doc = await openPdf(b);
        const { context } = doc;
        const items = [];
        const once = new Set();
        const add = (found) => {
            const key = `${found.label}|${found.value}`;
            if (found.value && !once.has(key)) items.push(found);
            once.add(key);
        };

        const info = context.lookup(context.trailerInfo.Info);
        if (info instanceof PDFLib.PDFDict) {
            for (const key of info.keys()) {
                const label = key.decodeText();
                const value = pdfText(info, label);
                const date = value.match(/^D:(\d{4})(\d\d)(\d\d)(\d\d)?(\d\d)?/);
                add(item(label === 'Creator' ? 'Software' : label === 'ModDate' ? 'Date changed' : label === 'CreationDate' ? 'Date created' : label,
                    date ? `${date[1]}-${date[2]}-${date[3]} ${date[4] || '00'}:${date[5] || '00'}` : value));
            }
        }

        const kept = new Set();
        const drop = (dict, ...keys) => keys.forEach((key) => dict.delete(pdfName(key)));
        eachDict(context, (dict) => {
            const metadata = dict.lookup(pdfName('Metadata'));
            if (metadata instanceof PDFLib.PDFRawStream) {
                try {
                    readXmp(utf8(PDFLib.decodePDFRawStream(metadata).decode())).forEach(add);
                } catch (e) {
                    add(item('XMP data', 'Unreadable', 'other'));
                }
            }
            if (dict.has(pdfName('EF'))) kept.add('Attached files, with whatever they contain');
            if (dict.has(pdfName('PieceInfo'))) add(item('Private data of an editing program', 'Present', 'software'));
            if (isComment(dict)) {
                const author = pdfText(dict, 'T');
                if (author) add(item('Comment author', author, 'people'));
                drop(dict, 'T', 'M', 'NM');
            }
            if (nameIn(dict, 'FT') === 'Sig' && dict.has(pdfName('V'))) {
                const signature = dict.lookup(pdfName('V'));
                add(item('Digital signature', signature instanceof PDFLib.PDFDict && pdfText(signature, 'Name') || 'Present', 'people'));
                drop(dict, 'V');
            }
            drop(dict, 'Metadata', 'PieceInfo', 'LastModified', 'CreationDate', 'ModDate');
        });
        drop(doc.catalog, 'Perms', 'DSS');

        for (const [ref, object] of context.enumerateIndirectObjects()) {
            if (!(object instanceof PDFLib.PDFRawStream)) continue;
            const filter = object.dict.lookup(pdfName('Filter'));
            const only = filter instanceof PDFLib.PDFArray && filter.size() === 1 ? filter.lookup(0) : filter;
            if (only !== pdfName('DCTDecode')) continue;
            const picture = await innerImage(object.contents);
            if (picture) {
                picture.items.map(inPicture).forEach(add);
                context.assign(ref, PDFLib.PDFRawStream.of(object.dict, picture.data));
            }
        }

        // Written is only what the document still refers to: not the removed data, and not what
        // earlier versions of the file left behind
        const { Root } = context.trailerInfo;
        context.trailerInfo.Info = context.trailerInfo.ID = undefined;
        const reachable = new Set();
        const queue = [Root];
        while (queue.length) {
            const object = queue.pop();
            if (object instanceof PDFLib.PDFRef) {
                if (!reachable.has(object)) {
                    reachable.add(object);
                    queue.push(context.lookup(object));
                }
            } else if (object instanceof PDFLib.PDFArray) {
                queue.push(...object.asArray());
            } else if (object instanceof PDFLib.PDFDict || object instanceof PDFLib.PDFStream) {
                queue.push(...(object.dict instanceof PDFLib.PDFDict ? object.dict : object).values());
            }
        }
        context.enumerateIndirectObjects().forEach(([ref]) => {
            if (!reachable.has(ref)) context.delete(ref);
        });
        return { data: await doc.save({ updateFieldAppearances: false, addDefaultPage: false }), items, kept: [...kept] };
    }

    // ---------- Word, Excel, PowerPoint and OpenDocument: a ZIP of XML files ----------

    async function openOffice(b) {
        let zip;
        try {
            zip = await JSZip.loadAsync(b);
        } catch (e) {
            throw new Unreadable('damaged');
        }
        const type = zip.file('mimetype') ? await zip.file('mimetype').async('string') : '';
        const kind = zip.file('[Content_Types].xml') ? 'Office document'
            : type.startsWith('application/vnd.oasis.opendocument') ? 'OpenDocument' : null;
        if (!kind) throw new Unreadable('zip');
        if (kind === 'OpenDocument' && /encryption-data/.test(await zip.file('META-INF/manifest.xml')?.async('string') || '')) {
            throw new Unreadable('encrypted');
        }
        return { zip, kind };
    }

    /** Paths on a computer or in a network that links in an office document point to. */
    const localTargets = (rels) => [...rels.matchAll(/Target="((?:file:|[A-Za-z]:|\\\\)[^"]*)"/g)].map((match) => unescapeXml(match[1]));

    const OFFICE_LABELS = {
        creator: 'Author', 'initial-creator': 'First author', lastModifiedBy: 'Last modified by', created: 'Date created', modified: 'Date changed',
        'creation-date': 'Date created', date: 'Date changed', 'print-date': 'Date printed', lastPrinted: 'Date printed', 'printed-by': 'Printed by person',
        revision: 'Times saved', 'editing-cycles': 'Times saved', title: 'Title', subject: 'Subject', description: 'Description',
        keywords: 'Keywords', keyword: 'Keywords', category: 'Category', Application: 'Software', generator: 'Software', Company: 'Company',
        Manager: 'Manager', Template: 'Template', TotalTime: 'Editing time in minutes', 'editing-duration': 'Editing time', HyperlinkBase: 'Link base',
    };

    async function office(b) {
        const { zip, kind } = await openOffice(b);
        const items = [];
        const kept = new Set();
        const names = (what, found) => {
            const list = [...new Set(found.map((match) => unescapeXml(match[1]).trim()))].filter((name) => name && name !== 'Author');
            if (list.length) items.push(item(what, list.join(', '), 'people'));
        };
        /** Rewrites a file inside the document, if it is there. */
        const edit = async (path, change) => {
            const file = zip.file(path);
            if (!file) return;
            const before = await file.async('string');
            const after = change(before);
            if (after !== before) zip.file(path, after);
        };
        const properties = (xml) => {
            for (const [, name, value] of xml.matchAll(/<(?:[\w-]+:)?([\w-]+)(?:\s[^>]*)?>([^<]+)</g)) {
                if (OFFICE_LABELS[name] && value.trim() && value !== '0') items.push(item(OFFICE_LABELS[name], unescapeXml(value)));
            }
            for (const [, name, value] of xml.matchAll(/<(?:meta:user-defined[^>]*?meta:name|property[^>]*?\sname)="([^"]*)"[^>]*>(?:<[^>]+>)?([^<]*)</g)) {
                if (value.trim()) items.push(item(unescapeXml(name), unescapeXml(value), 'other'));
            }
            return '';
        };
        const empty = {
            'docProps/core.xml': '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"/>',
            'docProps/app.xml': '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>',
            'docProps/custom.xml': '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"/>',
            'meta.xml': '<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="1.2"><office:meta/></office:document-meta>',
        };
        const paths = Object.keys(zip.files).filter((path) => !zip.files[path].dir);
        for (const path of paths) { // a chart inside an OpenDocument file has a meta.xml of its own
            const xml = empty[path] || (kind === 'OpenDocument' && path.endsWith('/meta.xml') && empty['meta.xml']);
            if (xml) await edit(path, (before) => properties(before) + `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n${xml}`);
        }

        for (const path of paths) {
            if (/^(docProps|Thumbnails)\/thumbnail/i.test(path)) {
                items.push(item('Preview image', 'A small picture of the first page', 'other'));
                zip.remove(path);
            } else if (/^(xl|ppt)\/printerSettings\//.test(path)) {
                items.push(item('Printer', 'Name and settings of the printer', 'device'));
                zip.remove(path);
            } else if (/^(word|xl|ppt)\/media\/|^Pictures\//.test(path)) {
                const picture = await innerImage(await zip.file(path).async('uint8array'));
                if (picture) {
                    items.push(...picture.items.map(inPicture));
                    zip.file(path, picture.data);
                }
            } else if (/\/embeddings\/./.test(path)) {
                try { // the workbook behind a chart, for example
                    const file = await office(await zip.file(path).async('uint8array'));
                    items.push(...file.items.map(inside('document')));
                    file.kept.forEach((entry) => kept.add(entry));
                    zip.file(path, file.data);
                } catch (e) {
                    kept.add('Embedded files that could not be read, with whatever they contain');
                }
            } else if (/^customXml\/item\d*\.xml$/.test(path)) {
                kept.add('Custom data stored by a template, an add-in or a company system');
            } else if (/\.rels$/.test(path)) {
                await edit(path, (xml) => xml.replace(/<Relationship\s[^>]*(?:thumbnail|printerSettings|attachedTemplate)"[^>]*\/>/g, (link) => {
                    const target = link.match(/attachedTemplate"/) && link.match(/Target="([^"]*)"/);
                    if (target) items.push(item('Template', unescapeXml(target[1])));
                    return '';
                }));
                localTargets(await zip.file(path).async('string')).forEach((target) => kept.add(`A link to ${target}`));
            } else if (path === 'word/people.xml') {
                await edit(path, (xml) => {
                    names('People', [...xml.matchAll(/(?:w15:author|w15:userId)="([^"]*)"/g)]);
                    return xml.replace(/<w15:person\s[\s\S]*?<\/w15:person>/g, '');
                });
            } else if (/^word\/.*\.xml$/.test(path)) {
                await edit(path, (xml) => {
                    names('Names on comments and changes', [...xml.matchAll(/\sw:author="([^"]*)"/g)]);
                    return xml.replace(/(\sw:author=)"[^"]*"/g, '$1"Author"').replace(/(\sw:initials=)"[^"]*"/g, '$1"A"')
                        .replace(/\sw:date="[^"]*"/g, '').replace(/\sw:rsid\w*="[^"]*"/g, '').replace(/<w:rsids>[\s\S]*?<\/w:rsids>/g, '')
                        .replace(/<w:attachedTemplate\s[^>]*\/>/g, '');
                });
            } else if (/^xl\/(comments|persons\/)|^ppt\/(commentAuthors|authors)/.test(path)) {
                await edit(path, (xml) => {
                    names('Names on comments', [...xml.matchAll(/<author>([^<]*)<\/author>/g), ...xml.matchAll(/\s(?:displayName|name|userId)="([^"]*)"/g)]);
                    return xml.replace(/<author>[^<]*<\/author>/g, '<author>Author</author>')
                        .replace(/(\s(?:displayName|name)=)"[^"]*"/g, '$1"Author"').replace(/(\s(?:initials|userId)=)"[^"]*"/g, '$1"Author"');
                });
            } else if (path === 'xl/workbook.xml') {
                await edit(path, (xml) => {
                    const folder = xml.match(/absPath\s[^>]*url="([^"]*)"/);
                    if (folder) items.push(item('Folder it was saved in', unescapeXml(folder[1]), 'location'));
                    names('Reserved by', [...xml.matchAll(/<fileSharing\s[^>]*userName="([^"]*)"/g)]);
                    return xml.replace(/<mc:AlternateContent[^>]*>(?:(?!<\/mc:AlternateContent>)[\s\S])*absPath[\s\S]*?<\/mc:AlternateContent>/, '')
                        .replace(/(<fileSharing\s[^>]*userName=)"[^"]*"/g, '$1""');
                });
            } else if (/^xl\/worksheets\/[^/]+\.xml$/.test(path)) {
                await edit(path, (xml) => xml.replace(/(<pageSetup\s[^>]*?)\sr:id="[^"]*"/g, '$1'));
            } else if (kind === 'OpenDocument' && /^(content|styles|settings)\.xml$/.test(path)) {
                await edit(path, (xml) => {
                    names('Names on comments and changes', [...xml.matchAll(/<dc:creator>([^<]*)<\/dc:creator>/g)]);
                    const printer = xml.match(/config:name="PrinterName"[^>]*>([^<]+)</);
                    if (printer) items.push(item('Printer', unescapeXml(printer[1]), 'device'));
                    return xml.replace(/<dc:creator>[^<]*<\/dc:creator>/g, '<dc:creator>Author</dc:creator>')
                        .replace(/(config:name="Printer(?:Name|Setup)"[^>]*>)[^<]*</g, '$1<');
                });
            } else if (path === 'META-INF/manifest.xml') {
                await edit(path, (xml) => xml.replace(/<manifest:file-entry\s[^>]*Thumbnails\/[^>]*\/>/g, ''));
            }
        }

        const date = new Date(Date.UTC(1980, 0, 1)); // every entry in a ZIP carries a time
        Object.values(zip.files).forEach((file) => { file.date = date; });
        if (kind === 'OpenDocument') { // the format wants this one uncompressed
            zip.file('mimetype', await zip.file('mimetype').async('string'), { compression: 'STORE', date });
        }
        return { data: await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE', comment: '' }), items, kind, kept: [...kept] };
    }

    /**
     * Reads the metadata of a file and makes a copy without it.
     * @return {{format: string, items: {label, value, group}[], data: Uint8Array, kept: string[]}}
     *         kept names what is still in the copy, because removing it would change the document
     * @throws {Unreadable} with the message unsupported, damaged, encrypted or zip
     */
    async function metadata(bytes) {
        const format = formatOf(bytes);
        if (!format) throw new Unreadable(startsWith(bytes, '\xD0\xCF\x11\xE0') ? 'old-office' : 'unsupported');
        const read = { ...IMAGES, PDF: pdf, ZIP: office }[format];
        const result = await read(bytes);
        return { format: result.kind || format, items: result.items, data: result.data, kept: result.kept || [] };
    }

    // ---------- Personal data in text ----------

    const luhn = (digits) => [...digits].reverse().reduce((sum, digit, i) => {
        const value = digit * (i % 2 ? 2 : 1);
        return sum + (value > 9 ? value - 9 : value);
    }, 0) % 10 === 0;
    const IBAN_LENGTH = { DE: 22, AT: 20, CH: 21, LI: 21, FR: 27, IT: 27, ES: 24, NL: 18, BE: 16, LU: 20, GB: 22, IE: 22, PL: 28,
        PT: 25, DK: 18, SE: 24, NO: 15, FI: 18, CZ: 24, SK: 24, HU: 28, RO: 24, GR: 27, HR: 21, SI: 19, BG: 22, EE: 20, LV: 21, LT: 20, TR: 26 };

    function iban(match) {
        const compact = match.replace(/ /g, '');
        const value = compact.slice(0, IBAN_LENGTH[compact.slice(0, 2)]);
        let rest = 0;
        for (const c of value.slice(4) + value.slice(0, 4)) {
            const n = parseInt(c, 36);
            rest = (rest * (n > 9 ? 100 : 10) + n) % 97;
        }
        return rest === 1 && value.length >= 15 ? value : null;
    }

    function card(match) {
        const digits = match.replace(/\D/g, '');
        return /^(4(\d{12}|\d{15}|\d{18})|(5[1-5]|2[2-7])\d{14}|3[47]\d{13}|6(011|5\d\d)\d{12}|3[068]\d{12})$/.test(digits) && luhn(digits)
            ? `ends in ${digits.slice(-4)}` : null;
    }

    const masked = (match) => `${match.slice(0, 6)}…`;

    // Quantifiers have an upper limit, so that no text can make a search run forever
    const PATTERNS = [
        ['high', 'Private key', /-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----/g],
        ['high', 'Access key or token', /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_\w{40,255}|glpat-[\w-]{20,64}|xox[abeprs]-[\w-]{10,255}|AIza[\w-]{35}|sk-[\w-]{20,255}|[sr]k_live_\w{16,255}|eyJ[\w-]{10,2000}\.eyJ[\w-]{10,4000}\.[\w-]{10,1000})/g, masked],
        ['high', 'Discord webhook', /https:\/\/(?:\w{1,10}\.)?discord(?:app)?\.com\/api\/webhooks\/\d{1,25}\/[\w-]{20,100}/g, () => 'Anyone with the link can post'],
        ['high', 'Password in a link', /\b[a-z][a-z0-9+]{1,20}:\/\/[^\s:/@]{1,100}:[^\s/@]{1,100}@[^\s/"'<>]{1,200}/gi, (match) => match.replace(/:[^:@]*@/, ':…@')],
        ['high', 'Password', /\b(?:password|passwd|pwd|passwort|kennwort|passphrase|secret|api[_-]?key|access[_-]?token)\b["']?\s{0,5}[:=]\s{0,5}["']?[^\s"',;<>]{4,200}/gi, (match) => match.replace(/([:=]\s*["']?).*/s, '$1…')],
        ['high', 'Bank account (IBAN)', /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g, iban],
        ['high', 'Payment card', /(?<![\d.,-])\d(?:[ -]?\d){12,18}(?![\d-])/g, card],
        ['medium', 'Email address', /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,5}\.[A-Za-z]{2,24}\b/g],
        ['medium', 'Phone number', /(?<![\w.,+-]|\d )(?:(?:\+|00)[1-9]\d{0,2}[ ()/.-]{0,3}\d(?:[ ()/.-]{0,3}\d){6,11}|\(?0[1-9]\d{1,4}\)?[ /-]{1,3}\d(?:[ -]?\d){4,9})(?![\w-])/g],
        ['medium', 'Date of birth', /\b(?:geboren(?: am)?|geb\.(?: am)?|geburtsdatum|geburtstag|date of birth|birth ?date|birthday|born(?: on)?|dob)[\s:]{0,5}\d{1,4}[./-] ?\d{1,2}[./-] ?\d{1,4}/gi],
        ['medium', 'US social security number', /(?<![\d-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/g],
        ['low', 'User name in a file path', /[A-Za-z]:\\Users\\[^\\\s"<>|]{1,64}|\/(?:home|Users)\/[\w.-]{1,64}/g],
        ['low', 'IP address', /(?<![\d.])(?!0\.|127\.|255\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g],
    ];

    /** @return {{level, title, values: string[]}[]} each kind once, each value once */
    function findInText(text) {
        return PATTERNS.map(([level, title, pattern, show]) => {
            const values = new Set();
            for (const [match] of text.matchAll(pattern)) {
                const value = show ? show(match) : match.trim();
                if (value) values.add(value);
            }
            return { level, title, values: [...values] };
        }).filter((finding) => finding.values.length);
    }

    /** The text of a plain text file, or null for a binary one. */
    function plainText(bytes) {
        if (bytes[0] === 0xFF && bytes[1] === 0xFE) return new TextDecoder('utf-16le').decode(bytes);
        if (bytes[0] === 0xFE && bytes[1] === 0xFF) return new TextDecoder('utf-16be').decode(bytes);
        if (bytes.subarray(0, 65536).includes(0)) return null;
        try {
            return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch (e) {
            const text = new TextDecoder('windows-1252').decode(bytes);
            const control = text.slice(0, 65536).match(/[\x01-\x08\x0E-\x1F]/g);
            return control && control.length > 10 ? null : text;
        }
    }

    const xmlText = (xml) => unescapeXml(xml.replace(/<\/(?:w:p|a:p|text:p|text:h|si|c|row|comment)>|<(?:w:tab|w:br|text:tab|text:line-break)\b[^>]*>/g, '\n').replace(/<[^>]+>/g, ''));

    /** Text and hidden parts of an office document. */
    async function officeContent(bytes) {
        const { zip } = await openOffice(bytes);
        const hidden = [];
        const texts = [];
        const add = (title, detail) => hidden.push({ level: 'medium', title, values: [detail] });
        const paths = Object.keys(zip.files);
        const counts = { changes: 0, vanish: 0, sheets: [], slides: 0, notes: 0 };
        const links = new Set();
        for (const path of paths) {
            if (/\.rels$/.test(path)) localTargets(await zip.file(path).async('string')).forEach((target) => links.add(target));
            if (!/^(word|xl|ppt)\/.*\.xml$|^content\.xml$/.test(path) || /\/(theme|styles|fontTable)/.test(path)) continue;
            const xml = await zip.file(path).async('string');
            const text = xmlText(xml);
            texts.push(text);
            counts.changes += (xml.match(/<w:(?:ins|del)\s|<text:changed-region/g) || []).length;
            counts.vanish += (xml.match(/<w:vanish\s*\/>/g) || []).length;
            if (/^ppt\/slides\//.test(path) && /<p:sld\s[^>]*show="0"/.test(xml)) counts.slides++;
            if (/^ppt\/notesSlides\//.test(path) && text.replace(/[\s\d]/g, '')) counts.notes++;
            if (path === 'xl/workbook.xml') {
                counts.sheets = [...xml.matchAll(/<sheet\s[^>]*>/g)].map((match) => match[0])
                    .filter((sheet) => /state="(?:hidden|veryHidden)"/.test(sheet)).map((sheet) => unescapeXml((sheet.match(/name="([^"]*)"/) || [])[1] || ''));
            }
            if (/^word\/comments\.xml$|^xl\/(?:comments|threadedComments)|^ppt\/comments\//.test(path) && text.trim() || /<office:annotation\b/.test(xml)) {
                add('Comments', 'The document contains comments');
            }
        }
        if (links.size) hidden.push({ level: 'medium', title: 'Links to local files', values: [...links] });
        if (counts.changes) add('Tracked changes', `${counts.changes} changes, including deleted text`);
        if (counts.vanish) add('Hidden text', 'Parts of the text are formatted as hidden');
        if (counts.sheets.length) add('Hidden sheets', counts.sheets.join(', '));
        if (counts.slides) add('Hidden slides', `${counts.slides}`);
        if (counts.notes) add('Speaker notes', `On ${counts.notes} slides`);
        if (paths.some((path) => /vbaProject\.bin$|^Basic\//.test(path))) add('Macros', 'The document contains program code');
        if (paths.some((path) => /\/embeddings\/./.test(path))) add('Embedded files', 'For example a whole workbook behind a chart. They were not searched');
        return { text: texts.join('\n'), hidden };
    }

    /** Comments, form entries and hidden parts of a PDF. The text of the pages comes from pdf.js. */
    async function pdfContent(bytes) {
        const doc = await openPdf(bytes);
        const texts = [];
        const found = { comments: 0, script: false, files: false };
        eachDict(doc.context, (dict) => {
            if (isComment(dict) && pdfText(dict, 'Contents')) {
                found.comments++;
                texts.push(pdfText(dict, 'Contents'));
            }
            if (dict.has(pdfName('FT'))) texts.push(pdfText(dict, 'V'));
            if (dict.has(pdfName('JS'))) found.script = true;
            if (dict.has(pdfName('EF'))) found.files = true;
        });
        const raw = new TextDecoder('latin1').decode(bytes);
        const versions = raw.split('startxref').length - 1 - (/\/Linearized\s/.test(raw.slice(0, 2048)) ? 1 : 0);
        const hidden = [
            found.comments && ['Comments', `${found.comments}`],
            found.files && ['Attached files', 'Other files are inside this PDF. They were not searched'],
            found.script && ['Scripts', 'The PDF contains program code'],
            versions > 1 && ['Earlier versions', 'The PDF was changed after it was first saved. Removed content may still be inside; the metadata remover leaves it out'],
        ].filter(Boolean).map(([title, detail]) => ({ level: 'medium', title, values: [detail] }));
        return { text: texts.join('\n'), hidden };
    }

    return { formatOf, metadata, findInText, plainText, officeContent, pdfContent, same, Unreadable };
})();
