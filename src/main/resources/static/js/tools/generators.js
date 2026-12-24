(() => {
    const { $ } = Tools;

    /** An even random number from 0 to max - 1. A plain remainder would favour the low ones. */
    function randomBelow(max) {
        const limit = Math.floor(2 ** 32 / max) * max;
        const buffer = new Uint32Array(1);
        do {
            crypto.getRandomValues(buffer);
        } while (buffer[0] >= limit);
        return buffer[0] % max;
    }

    const pick = (list) => list[randomBelow(list.length)];
    const SETS = {
        lower: 'abcdefghijklmnopqrstuvwxyz',
        upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        digits: '0123456789',
        symbols: '!@#$%&*-_=+?.:;,()[]{}',
    };

    function password() {
        const length = Number($('length').value);
        const sets = Object.keys(SETS).filter((id) => $(id).checked)
            .map((id) => ($('clear').checked ? SETS[id].replace(/[lI1O0]/g, '') : SETS[id]));
        const all = sets.join('');
        let result;
        do { // many sites insist on every kind of character
            result = Array.from({ length }, () => pick(all)).join('');
        } while (!sets.every((set) => [...set].some((c) => result.includes(c))));

        // How many passwords have every kind: all, minus those that lack some (inclusion-exclusion)
        let share = 0;
        for (let missing = 0; missing < 1 << sets.length; missing++) {
            const left = sets.filter((_, i) => !(missing >> i & 1)).join('').length;
            const sign = sets.filter((_, i) => missing >> i & 1).length % 2 ? -1 : 1;
            share += sign * (left / all.length) ** length;
        }
        return [result, length * Math.log2(all.length) + Math.log2(share)];
    }

    let words;

    function passphrase() {
        const count = Number($('length').value);
        const chosen = Array.from({ length: count }, () => pick(words))
            .map((word) => ($('capital').checked ? word[0].toUpperCase() + word.slice(1) : word));
        if ($('number').checked) chosen.push(randomBelow(100));
        return [chosen.join($('separator').value),
            count * Math.log2(words.length) + ($('number').checked ? Math.log2(100) : 0)];
    }

    const make = $('tool').dataset.tool === 'password' ? password : passphrase;

    function generate() {
        $('lengthValue').textContent = $('length').value;
        const [secret, bits] = make();
        $('secret').textContent = secret;
        const verdict = bits < 50 ? 'Weak' : bits < 75 ? 'Good for online accounts' : 'Strong, also for encrypted files';
        $('strength').textContent = `${verdict}. One of about 2 to the power of ${Math.floor(bits)} possibilities.`;
    }

    $('copy').addEventListener('click', () => Tools.copy($('secret').textContent, $('copy')));
    $('again').addEventListener('click', generate);
    $('options').addEventListener('input', (e) => {
        if (make === password && !Object.keys(SETS).some((id) => $(id).checked)) {
            e.target.checked = true; // the last kind of character stays
        }
        generate();
    });

    if (make === password) {
        generate();
    } else {
        fetch('/vendor/eff-wordlist/2016-07-18/eff_large_wordlist.txt')
            .then((response) => (response.ok ? response.text() : Promise.reject(new Error(response.status))))
            .then((text) => {
                words = text.trim().split('\n').map((line) => line.trim().split(/\s+/)[1]);
                if (words.length !== 7776) throw new Error('Word list is incomplete');
                $('copy').disabled = $('again').disabled = false;
                generate();
            })
            .catch(() => { $('strength').textContent = 'The word list could not be loaded. Reload the page to try again.'; });
    }
})();
