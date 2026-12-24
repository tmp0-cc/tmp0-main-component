(() => {
    const { $, status } = Tools;
    const stage = $('stage');
    const canvas = $('canvas');
    let image = null;
    let fileType = '';
    let boxes = []; // { x, y, w, h } as shares of the picture, with the element that shows it
    let drawing = null;

    const clamp = (value, max) => Math.min(Math.max(value, 0), max);

    function place(box) {
        for (const [property, value] of [['left', box.x], ['top', box.y], ['width', box.w], ['height', box.h]]) {
            box.element.style[property] = `${value * 100}%`;
        }
    }

    function add(x, y, w, h) {
        const element = Tools.el('div', 'redact-box');
        const box = { x, y, w, h, element };
        element.tabIndex = 0;
        element.setAttribute('role', 'group');
        element.setAttribute('aria-label', 'Black box. Arrow keys move it, Shift and arrow keys resize it, Delete removes it.');
        element.addEventListener('keydown', (e) => onKey(e, box));
        stage.append(element);
        boxes.push(box);
        place(box);
        update();
        return box;
    }

    function remove(box) {
        box.element.remove();
        boxes = boxes.filter((other) => other !== box);
        update();
    }

    function update() {
        $('undo').disabled = $('save').disabled = !boxes.length;
    }

    function onKey(e, box) {
        const step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
        if (e.key === 'Delete' || e.key === 'Backspace') {
            e.preventDefault();
            remove(box);
            $('addBox').focus();
        } else if (step) {
            e.preventDefault();
            const [dx, dy] = step.map((direction) => direction * 0.01);
            if (e.shiftKey) {
                box.w = Math.max(0.01, clamp(box.w + dx, 1 - box.x));
                box.h = Math.max(0.01, clamp(box.h + dy, 1 - box.y));
            } else {
                box.x = clamp(box.x + dx, 1 - box.w);
                box.y = clamp(box.y + dy, 1 - box.h);
            }
            place(box);
        }
    }

    const position = (e) => {
        const area = canvas.getBoundingClientRect();
        return [clamp((e.clientX - area.left) / area.width, 1), clamp((e.clientY - area.top) / area.height, 1)];
    };

    stage.addEventListener('pointerdown', (e) => {
        if (e.button !== 0 || drawing) return;
        e.preventDefault();
        stage.setPointerCapture(e.pointerId);
        const [x, y] = position(e);
        drawing = { x, y, id: e.pointerId, box: add(x, y, 0, 0) };
    });
    stage.addEventListener('pointermove', (e) => {
        if (!drawing || e.pointerId !== drawing.id) return;
        const [x, y] = position(e);
        Object.assign(drawing.box, {
            x: Math.min(x, drawing.x), y: Math.min(y, drawing.y),
            w: Math.abs(x - drawing.x), h: Math.abs(y - drawing.y),
        });
        place(drawing.box);
    });
    const finish = (e) => {
        if (!drawing || e.pointerId !== drawing.id) return;
        const { box } = drawing;
        drawing = null;
        const area = canvas.getBoundingClientRect();
        if (box.w * area.width < 3 || box.h * area.height < 3) remove(box); // a click, not a box
    };
    stage.addEventListener('pointerup', finish);
    stage.addEventListener('pointercancel', finish);

    $('addBox').addEventListener('click', () => add(0.4, 0.45, 0.2, 0.1).element.focus());
    $('undo').addEventListener('click', () => remove(boxes[boxes.length - 1]));

    async function save() {
        const context = canvas.getContext('2d', { willReadFrequently: true });
        context.fillStyle = '#000000';
        const readable = boxes.every((box) => {
            // Outwards to whole pixels, so no edge pixel stays half visible
            const left = Math.floor(box.x * canvas.width);
            const top = Math.floor(box.y * canvas.height);
            const width = Math.ceil((box.x + box.w) * canvas.width) - left;
            const height = Math.ceil((box.y + box.h) * canvas.height) - top;
            context.fillRect(left, top, width, height);
            const pixel = context.getImageData(left + (width >> 1), top + (height >> 1), 1, 1).data;
            return pixel[0] < 8 && pixel[1] < 8 && pixel[2] < 8 && pixel[3] === 255;
        });
        // Tor Browser and Firefox with fingerprinting protection hand out noise instead of the picture
        if (!readable) throw new Error('canvas');
        const type = fileType === 'image/jpeg' ? 'image/jpeg' : 'image/png';
        const blob = await new Promise((resolve) => canvas.toBlob(resolve, type, 0.92));
        if (!blob) throw new Error('size');
        const name = `redacted.${type === 'image/jpeg' ? 'jpg' : 'png'}`;
        Tools.save(blob, name, type);
        status(`Saved as ${name}. Open it once and check it before you share it.`);
    }

    $('save').addEventListener('click', async () => {
        $('save').disabled = true;
        status('Saving…');
        await Tools.paint();
        try {
            await save();
        } catch (e) {
            console.error(e);
            status(e.message === 'canvas'
                ? 'Your browser protects against fingerprinting and does not let this page read the picture back. Allow canvas access for this site and try again.'
                : 'The picture could not be saved. It may be too large for this device.', true);
        } finally {
            const context = canvas.getContext('2d');
            context.clearRect(0, 0, canvas.width, canvas.height);
            context.drawImage(image, 0, 0); // the boxes stay movable
            update();
        }
    });

    Tools.onFile(async (file) => {
        status('Opening…');
        let opened;
        try {
            opened = await createImageBitmap(file);
        } catch (e) {
            status('Your browser cannot show this file as a picture. Try JPEG, PNG or WebP.', true);
            return;
        }
        if (image) image.close();
        image = opened;
        fileType = file.type;
        [...boxes].forEach(remove);
        canvas.width = image.width;
        canvas.height = image.height;
        canvas.getContext('2d', { willReadFrequently: true }).drawImage(image, 0, 0);
        $('result').classList.remove('hidden');
        status('');
    });
})();
