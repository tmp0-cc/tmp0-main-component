(() => {
    const { $, el, status } = Tools;
    const GROUPS = [['location', 'Location'], ['people', 'People'], ['device', 'Device'], ['dates', 'Dates'], ['software', 'Software'], ['other', 'Other']];
    const PROBLEMS = {
        encrypted: 'This document is protected with a password. Remove the password first, then choose it again.',
        damaged: 'This file is damaged or incomplete and could not be read.',
        zip: 'ZIP archives are not supported. Unpack it and choose the files inside.',
        'old-office': 'This Office file has a password or is in an old format (.doc, .xls, .ppt). Save it without a password as .docx, .xlsx or .pptx and choose that file.',
        unsupported: 'This format is not supported. The file may still contain metadata.',
    };
    let cleaned = null;
    let run = 0; // only the file chosen last may show its result

    Tools.onFile(async (file) => {
        const mine = ++run;
        $('result').classList.add('hidden');
        cleaned = null;
        status('Reading…');
        await Tools.paint();
        let result;
        try {
            result = await Inspect.metadata(new Uint8Array(await file.arrayBuffer()));
        } catch (e) {
            console.error(e);
            if (mine !== run) return;
            status(PROBLEMS[e.message] || 'This file could not be read.', true);
            return;
        }
        if (mine !== run) return;
        cleaned = { data: result.data, name: file.name, type: file.type };
        if (result.items.length) {
            status('');
            $('found').replaceChildren(...GROUPS.map(([group, title]) => [title, result.items.filter((item) => item.group === group)])
                .filter(([, items]) => items.length)
                .map(([title, items]) => Tools.list(title, items.map(({ label, value }) => [label, value]))));
        } else {
            status(result.kept.length ? '' : `No metadata found in this ${result.format} file.`);
            $('found').replaceChildren();
        }
        if (result.kept.length) {
            $('found').append(el('div', 'notice mb-6', el('p', 'mb-2', 'This stays in the file, because it is part of its content. Check it yourself:'),
                el('ul', 'space-y-2', ...result.kept.map((entry) => el('li', 'modal-li modal-li-dot break-words', entry)))));
        }
        $('clean').classList.toggle('hidden', !result.items.length);
        $('result').classList.remove('hidden');
    }, 200 * 1024 * 1024);

    $('clean').addEventListener('click', async () => {
        // What is saved is read once more, so the message rests on the result and not on the intention
        const { data, name, type } = cleaned;
        let left;
        try {
            left = (await Inspect.metadata(data)).items.map((item) => item.label);
        } catch (e) {
            console.error(e);
            left = ['the copy could not be read'];
        }
        if (left.length) {
            status(`The copy was not saved, because it did not pass the check: ${left.join(', ')}.`, true);
            return;
        }
        const savedAs = name.replace(/(\.[^.]*)?$/, '-clean$1');
        Tools.save(data, savedAs, type);
        status(`Saved as ${savedAs}.`);
    });
})();
