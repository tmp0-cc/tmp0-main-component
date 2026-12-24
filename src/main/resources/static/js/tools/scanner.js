(() => {
    const { $, el, status } = Tools;
    const MAX_TEXT = 50 * 1000 * 1000;
    const LEVELS = [['high', 'Do not share this without checking'], ['medium', 'Personal or hidden content'], ['low', 'Minor traces']];

    /** The text of all pages, and how many pages have none. */
    async function pdfPages(bytes) {
        const pdfjs = await import('/vendor/pdfjs-dist/6.5.438/pdf.min.mjs');
        pdfjs.GlobalWorkerOptions.workerSrc = '/vendor/pdfjs-dist/6.5.438/pdf.worker.min.mjs';
        const task = pdfjs.getDocument({ data: bytes });
        try {
            const doc = await task.promise;
            const pages = [];
            for (let i = 1; i <= doc.numPages; i++) {
                status(`Reading page ${i} of ${doc.numPages}…`);
                const { items } = await (await doc.getPage(i)).getTextContent();
                pages.push(items.map((item) => item.str + (item.hasEOL ? '\n' : '')).join(''));
            }
            return { text: pages.join('\n'), empty: pages.filter((page) => !page.trim()).length, count: pages.length };
        } finally {
            task.destroy();
        }
    }

    async function scan(file) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        const format = Inspect.formatOf(bytes);
        const findings = [];
        const missed = [];
        let text = file.name;

        if (['JPEG', 'PNG', 'WebP'].includes(format)) missed.push('What the picture shows, including text in it');
        if (format === 'PDF') {
            try {
                const content = await Inspect.pdfContent(bytes);
                findings.push(...content.hidden);
                text += `\n${content.text}`;
            } catch (e) {
                missed.push('Comments, forms and hidden parts of the PDF: it is protected or damaged');
            }
            try {
                const pages = await pdfPages(bytes.slice()); // pdf.js takes the buffer over
                text += `\n${pages.text}`;
                if (pages.empty) missed.push(`${pages.empty} of ${pages.count} pages: they have no readable text and may be scans`);
            } catch (e) {
                console.error(e);
                missed.push('The text of the pages: the PDF is protected or damaged');
            }
        } else if (format === 'ZIP') {
            try {
                const content = await Inspect.officeContent(bytes);
                findings.push(...content.hidden);
                text += `\n${content.text}`;
            } catch (e) {
                missed.push(e.message === 'zip' ? 'The files in the archive: unpack it and scan them one by one' : 'The content: it is protected or damaged');
            }
        } else if (!format) {
            const plain = Inspect.plainText(bytes);
            if (plain === null) missed.push('The content: this format is not supported, only the file name was searched');
            else text += `\n${plain}`;
        }

        if (format) {
            try {
                const { items } = await Inspect.metadata(bytes);
                for (const [group, level, title] of [['location', 'high', 'Location in the metadata'], ['people', 'medium', 'Names in the metadata'],
                    ['device', 'low', 'Device in the metadata'], ['dates', 'low', 'Dates in the metadata'], ['software', 'low', 'Software in the metadata'], ['other', 'low', 'Other metadata']]) {
                    const values = items.filter((item) => item.group === group).map((item) => `${item.label}: ${item.value}`);
                    if (values.length) findings.push({ level, title, values, metadata: true });
                }
            } catch (e) {
                missed.push('The metadata: it could not be read');
            }
        }

        if (text.length > MAX_TEXT) {
            text = text.slice(0, MAX_TEXT);
            missed.push('The end of the text: only the first 50 million characters were searched');
        }
        status('Searching…');
        await Tools.paint();
        findings.push(...Inspect.findInText(text));
        return { findings, missed, isImage: ['JPEG', 'PNG', 'WebP'].includes(format) };
    }

    const link = (href, text) => {
        const a = el('a', 'modal-link', text);
        a.href = href;
        return a;
    };
    const shorten = (values) => values.slice(0, 5).join('\n') + (values.length > 5 ? `\nand ${values.length - 5} more` : '');

    let run = 0;
    Tools.onFile(async (file) => {
        const mine = ++run;
        $('result').classList.add('hidden');
        status('Reading…');
        await Tools.paint();
        let result;
        try {
            result = await scan(file);
        } catch (e) {
            console.error(e);
            if (mine === run) status('This file could not be read. Choose it again.', true);
            return;
        }
        if (mine !== run) return;
        const { findings, missed, isImage } = result;
        const parts = LEVELS.map(([level, title]) => [title, findings.filter((finding) => finding.level === level)])
            .filter(([, list]) => list.length)
            .map(([title, list]) => Tools.list(title, list.map((finding) => [finding.title, el('span', 'tool-lines', shorten(finding.values))])));
        const next = [];
        if (findings.some((finding) => finding.metadata)) next.push(link('/tools/metadata', 'Remove the metadata'));
        if (isImage) next.push(link('/tools/redactor', 'Black out parts of the picture'));
        if (next.length) parts.push(el('p', 'text-sm mb-6', ...next.flatMap((a, i) => (i ? [' or ', a] : [a]))));
        if (missed.length) {
            const list = el('ul', 'space-y-2', ...missed.map((entry) => el('li', 'modal-li modal-li-no', entry)));
            parts.push(el('div', 'notice', el('p', 'mb-2', 'Not searched:'), list));
        }
        $('result').replaceChildren(...parts);
        $('result').classList.remove('hidden');
        status(findings.length ? `${findings.length} ${findings.length === 1 ? 'kind' : 'kinds'} of findings in ${file.name}`
            : 'None of the known patterns was found. This does not mean the file is safe to share.');
    }, 200 * 1024 * 1024);
})();
