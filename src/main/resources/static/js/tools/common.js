// Shared by the pages under /tools. Files, text and passwords never leave the page; only leaks.js talks to a server.
const Tools = {
    $: (id) => document.getElementById(id),

    /** Creates an element; children may be strings. Text is never parsed as HTML. */
    el(tag, className, ...children) {
        const element = document.createElement(tag);
        if (className) element.className = className;
        element.append(...children);
        return element;
    },

    status(message, isError) {
        const status = Tools.$('status');
        status.textContent = message || '';
        status.classList.toggle('is-error', !!isError);
    },

    /** Lets the browser draw the last status before work that blocks the page. */
    paint: () => new Promise((resolve) => setTimeout(resolve, 50)),

    size(bytes) {
        const units = ['bytes', 'KB', 'MB', 'GB'];
        let unit = 0;
        while (bytes >= 1024 && unit < 3) {
            bytes /= 1024;
            unit++;
        }
        return `${unit ? bytes.toFixed(1) : bytes} ${units[unit]}`;
    },

    /**
     * Calls onFile for a chosen or dropped file. A drop anywhere on the page counts: next to
     * the box, the browser would otherwise leave the page and open the file.
     */
    onFile(onFile, maxBytes) {
        const input = Tools.$('file');
        const box = input.closest('.tool-drop');
        const take = (file) => {
            if (!file) return;
            if (maxBytes && file.size > maxBytes) {
                Tools.status(`This file is ${Tools.size(file.size)}. The limit is ${Tools.size(maxBytes)}.`, true);
                return;
            }
            Tools.$('fileLabel').textContent = file.name;
            Tools.$('fileHint').textContent = Tools.size(file.size);
            onFile(file);
        };
        input.addEventListener('change', () => {
            take(input.files[0]);
            input.value = ''; // the same file can be chosen again
        });
        document.addEventListener('dragover', (e) => {
            e.preventDefault();
            box.classList.add('is-over');
        });
        document.addEventListener('dragleave', (e) => {
            if (!e.relatedTarget) box.classList.remove('is-over');
        });
        document.addEventListener('drop', (e) => {
            e.preventDefault();
            box.classList.remove('is-over');
            take(e.dataTransfer.files[0]);
        });
    },

    save(data, name, type) {
        const url = URL.createObjectURL(new Blob([data], { type: type || 'application/octet-stream' }));
        const link = Tools.el('a');
        link.href = url;
        link.download = name;
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
    },

    /** Copies text and says so on the button. */
    async copy(text, button) {
        const label = button.dataset.label || (button.dataset.label = button.textContent);
        try {
            await navigator.clipboard.writeText(text);
            button.textContent = 'Copied';
        } catch (e) {
            button.textContent = 'Copying was blocked, select the text instead';
        }
        setTimeout(() => { button.textContent = label; }, 2000);
    },

    /** A titled list of label and value. */
    list(title, rows) {
        return Tools.el('section', 'tool-found', Tools.el('h2', '', title),
            Tools.el('dl', '', ...rows.map(([label, value]) =>
                Tools.el('div', '', Tools.el('dt', '', label), Tools.el('dd', '', value)))));
    },
};
