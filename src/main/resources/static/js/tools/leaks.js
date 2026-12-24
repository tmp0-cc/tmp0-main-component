/** Judges the addresses WebRTC gives away. Kept apart from the page so that it can be tested. */
const Leaks = {
    isLocal: (address) => /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd]|fe[89ab])/i.test(address),

    /** The parts of one candidate line. raddr is where the browser sent from, which can be a local address. */
    parse(line) {
        const parts = line.split(' ');
        if (parts.length < 8) return [];
        const candidate = { address: parts[4], type: parts[7], protocol: parts[2].toLowerCase(), port: parts[5] };
        const related = parts[parts.indexOf('raddr') + 1];
        return parts.includes('raddr') && related && !/^(0\.0\.0\.0|::)$/.test(related)
            ? [candidate, { address: related, type: 'raddr', protocol: candidate.protocol, port: parts[parts.indexOf('rport') + 1] }] : [candidate];
    },

    /** The eight groups of an IPv6 address as numbers. */
    groups(address) {
        const [head, tail] = address.split('::').map((part) => (part ? part.split(':') : []));
        return (tail ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head).map((group) => parseInt(group, 16));
    },

    /** The hardware address inside an old-style IPv6 address, or null. It stays the same in every network. */
    mac(address) {
        if (!address.includes(':')) return null;
        const bytes = Leaks.groups(address).slice(4).flatMap((group) => [group >> 8, group & 255]);
        if (bytes[3] !== 0xFF || bytes[4] !== 0xFE || !(bytes[0] & 2)) return null;
        return [bytes[0] ^ 2, bytes[1], bytes[2], ...bytes.slice(5)].map((byte) => byte.toString(16).padStart(2, '0')).join(':');
    },

    /** What kind of address it is, in words. */
    describe(address) {
        if (address.endsWith('.local')) return 'hidden behind a random name';
        if (/^(127\.|::1$)/.test(address)) return 'this device itself';
        if (/^(169\.254\.|fe[89ab])/i.test(address)) return 'only valid on this network cable or Wi-Fi';
        if (/^100\./.test(address) && Leaks.isLocal(address)) return 'shared by the provider, or a VPN such as Tailscale';
        if (Leaks.isLocal(address)) return 'home, company or VPN network';
        return address.includes(':') ? 'public IPv6' : 'public IPv4';
    },

    /**
     * Compares two tests, one with and one without VPN, in either order.
     * @param a and b: {found, seen} as judged and as the server saw it
     * @return "unknown" (server view missing), "unchanged" (the website saw the same address twice),
     *         "leak" / "unclear" (an address came up in both), "untested" or "clean"
     */
    compare(a, b) {
        if (!a.seen || !b.seen) return { verdict: 'unknown', shared: [] };
        if (Leaks.key(a.seen) === Leaks.key(b.seen)) return { verdict: 'unchanged', shared: [] };
        const all = (run) => [...run.found, run.seen];
        const known = new Set(all(a).map(Leaks.key));
        const shared = [...new Set(all(b).filter((address) => known.has(Leaks.key(address))))];
        // One view in IPv4 and one in IPv6 can also be the same connection without any VPN
        if (shared.length) return { verdict: a.seen.includes(':') === b.seen.includes(':') ? 'leak' : 'unclear', shared };
        return { verdict: a.found.length && b.found.length ? 'clean' : 'untested', shared };
    },

    /** An IPv6 connection is known by its first half, written the way the server does (IpUtils.clientKey). */
    key(address) {
        if (!address.includes(':') || address.endsWith('/64')) return address;
        return `${Leaks.groups(address).slice(0, 4).map((group) => group.toString(16)).join(':')}::/64`;
    },

    /**
     * @param candidates {address, type} as reported by the browser
     * @param seen the visitor's address as the server sees it, or null if unknown
     * @return verdict: "different" (from the website's view), "compare" (nothing to compare with),
     *         "untested" (no public address came back), "local" or "same"
     */
    judge(candidates, seen) {
        const addresses = [...new Set(candidates.map((candidate) => candidate.address))];
        const real = addresses.filter((address) => address && !address.endsWith('.local'));
        const local = real.filter(Leaks.isLocal);
        const found = real.filter((address) => !Leaks.isLocal(address));
        const comparable = (address) => !!seen && !Leaks.isLocal(seen) && address.includes(':') === seen.includes(':');
        const different = found.filter((address) => comparable(address) && Leaks.key(address) !== Leaks.key(seen));

        let verdict = local.length ? 'local' : 'same';
        if (!found.length) verdict = 'untested';
        else if (different.length) verdict = 'different';
        else if (!found.every(comparable) || !candidates.some((candidate) => candidate.type === 'srflx')) verdict = 'compare';
        return { verdict, found, local, hidden: addresses.length > real.length };
    },
};

if (typeof document !== 'undefined') (() => {
    const { $, el, status } = Tools;
    const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    const show = (danger, title, text, ...lists) => $('result').replaceChildren(
        el('div', `notice tool-verdict mb-6${danger ? ' notice-danger' : ''}`, el('strong', '', title), text), ...lists);

    async function getJson(url, options) {
        const response = await fetch(url, { cache: 'no-store', ...options });
        if (!response.ok) throw new Error(response.status === 429 ? 'Too many tests in a short time. Wait a minute and try again.' : `HTTP ${response.status}`);
        return response.json();
    }

    /** Collects what the browser would tell the other side of a connection. No connection is made. */
    async function candidates() {
        const connection = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] });
        const list = [];
        try {
            const complete = new Promise((resolve) => {
                connection.onicecandidate = ({ candidate }) => {
                    if (!candidate) return resolve();
                    list.push(...Leaks.parse(candidate.candidate));
                };
            });
            connection.createDataChannel('test');
            await connection.setLocalDescription(await connection.createOffer());
            await Promise.race([complete, wait(8000)]);
        } finally {
            connection.close();
        }
        return list;
    }

    const SOURCES = { host: 'Network card', srflx: 'Seen by the test server', prflx: 'Seen by the other side', relay: 'Relay', raddr: 'Sent from' };
    let previous = null; // the last test on this page, never stored

    function comparison(current) {
        const { verdict, shared } = Leaks.compare(previous, current);
        const [danger, title, text] = {
            unknown: [false, 'Comparison not possible', 'In one of the two tests we could not determine the address this website sees.'],
            unchanged: [false, 'This website saw the same address both times', 'If you switched your VPN on or off in between, it does not cover this website.'],
            leak: [true, 'The same address came up in both tests', `${shared.join(', ')} was visible both times. If you switched your VPN on or off in between, WebRTC goes past it.`],
            unclear: [false, 'The same address came up in both tests', `${shared.join(', ')} was visible both times, but this website was reached once over IPv4 and once over IPv6. If you switched your VPN in between, WebRTC goes past it. Otherwise this is normal.`],
            untested: [false, 'Comparison not possible', 'In at least one of the two tests, WebRTC returned no public address.'],
            clean: [false, 'No address in common', 'The public addresses changed completely between the two tests, also through WebRTC. That is what a working VPN looks like.'],
        }[verdict];
        return el('div', `notice tool-verdict mb-6${danger ? ' notice-danger' : ''}`, el('strong', '', `Compared with the previous test: ${title}`), text);
    }

    async function webrtc() {
        if (typeof RTCPeerConnection === 'undefined') {
            show(false, 'WebRTC is off', 'This browser does not offer WebRTC to websites, so nothing can leak this way.');
            return;
        }
        const [list, seen] = await Promise.all([candidates(),
            getJson('/api/tools/address').then((answer) => answer.address, () => null)]);
        const { verdict, found, local, hidden } = Leaks.judge(list, seen);
        const [danger, title, text] = {
            different: [true, 'WebRTC shows another address', 'It differs from the one this website sees. If you use a VPN or proxy, websites can see past it.'],
            compare: [false, 'Compare the addresses yourself', 'At least one address could not be compared automatically, for example because one is IPv4 and the other IPv6. With a VPN, every address below should belong to the VPN.'],
            untested: [false, 'No public address came back', 'Either WebRTC is restricted here or the test server could not be reached. This does not prove that nothing leaks.'],
            local: [false, 'No other public address, but a local one', 'WebRTC shows the same public address as this website sees. It also shows the address of this device in its own network, which helps to recognise you.'],
            same: [false, 'No leak found', 'WebRTC shows only the address this website sees anyway.'],
        }[verdict];
        const macs = [...new Set([...found, ...local].map(Leaks.mac).filter(Boolean))];
        const current = { found, seen };
        show(danger, title, text, ...(previous ? [comparison(current)] : []), Tools.list('Addresses', [
            ['Seen by this website', seen || 'Could not be determined'],
            ['Public, through WebRTC', found.join('\n') || 'None'],
            ['Local, through WebRTC', local.join('\n') || (hidden ? 'Hidden by the browser' : 'None')],
            ...(macs.length ? [['Hardware address', `${macs.join('\n')}\nPart of your IPv6 address. It stays the same in every network, so you can be recognised by it. Turn on IPv6 privacy extensions.`]] : []),
        ]), Tools.list('Everything WebRTC reported', list.length ? list.map(({ address, type, protocol, port }) =>
            [SOURCES[type] || type, `${address}\n${Leaks.describe(address)}, ${protocol.toUpperCase()} port ${port}`]) : [['Result', 'Nothing']]));
        previous = current;
    }

    async function dns() {
        const { token, names } = await getJson('/api/tools/dns-leak', { method: 'POST' });
        // The names have no address, so every request fails. Looking them up is the test.
        await Promise.all(names.map((name) => fetch(`https://${name}/`, { mode: 'no-cors', signal: AbortSignal.timeout(10000) }).catch(() => {})));
        await wait(1500); // a second resolver may be slower than the one the browser waited for
        const { resolvers } = await getJson(`/api/tools/dns-leak/${token}`);
        if (!resolvers.length) {
            show(false, 'The test did not work', 'No lookup reached us, so nothing can be said about your DNS. A filter or a network without DNS access can be the reason.');
            return;
        }
        show(false, resolvers.length === 1 ? '1 resolver looked up names for you' : `${resolvers.length} resolver addresses looked up names for you`,
            'With a VPN they should belong to the VPN or to the DNS service you chose. If they belong to your internet provider, your DNS leaks.',
            Tools.list('Resolvers', resolvers.map((address, i) => [`Address ${i + 1}`, address])));
    }

    const run = $('tool').dataset.tool === 'webrtc' ? webrtc : dns;
    $('go').addEventListener('click', async () => {
        $('go').disabled = true;
        $('result').replaceChildren();
        status('Testing. This can take a few seconds.');
        try {
            await run();
            status('');
            $('go').textContent = 'Test again';
        } catch (e) {
            console.warn('Test failed', e);
            status(/^Too many/.test(e.message) ? e.message : 'The test could not be carried out. Check your connection and try again.', true);
        }
        $('go').disabled = false;
    });
})();
