package cc.tmp0.util;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Works out which client a request comes from. Rate limits, brute-force lockouts, abuse
 * blocks and the bot statistics all key on the result, so getting it wrong either lets a
 * client pick its own identity or lumps every visitor together.
 *
 * <p><b>Whose word is taken.</b> A connection from a public address is its own witness:
 * {@code getRemoteAddr()} is that address and no header changes it. Behind a reverse proxy on
 * the same host or private network Tomcat has already replaced it with the client's address
 * from {@code X-Forwarded-For} ({@code server.forward-headers-strategy: native}), and no
 * further header is needed. Headers such as {@code CF-Connecting-IP} matter only when the
 * connection comes from a proxy that Tomcat does not unwrap, a CDN edge above all. They are
 * therefore honoured only if the connection itself comes from a trusted proxy: a loopback or
 * private address, a Cloudflare edge, or a range from {@code TRUSTED_PROXIES}. From anyone
 * else they are ignored, because anyone else can write whatever they like into them. They used
 * to be believed from every sender, which let a client that reached the server directly, or
 * through a proxy that passes headers along, choose a fresh identity per request.
 *
 * <p>The private network is trusted in all of this, by Tomcat as much as by this class: a
 * machine on it that can reach the server's port is taken for a proxy and may name any client.
 * That is fine for counting. Where an address decides what somebody may see, use
 * {@link #peerAddress}, and narrow {@code server.tomcat.remoteip.internal-proxies} if the
 * private network holds machines that are not yours.
 *
 * <p><b>IPv6.</b> A single customer usually holds a whole /64, 2^64 addresses. Limiting each
 * of them separately limits nothing, so an IPv6 client is identified by its /64.
 */
public final class IpUtils {

    private IpUtils() {}

    private static final Logger log = LoggerFactory.getLogger(IpUtils.class);

    /** Loopback, private, link-local and carrier-grade NAT ranges: where one's own proxy lives. */
    private static final List<String> LOCAL_RANGES = List.of(
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
            "::1/128", "fc00::/7", "fe80::/10");

    /** Cloudflare's edge, from https://www.cloudflare.com/ips/ (unchanged for years; extend with TRUSTED_PROXIES). */
    private static final List<String> CLOUDFLARE_RANGES = List.of(
            "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
            "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
            "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
            "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
            "2a06:98c0::/29", "2c0f:f248::/32");

    /**
     * Request attribute holding the address the connection was opened from, before any
     * header was applied to it. Set by {@code PeerAddressConfig} on a real server.
     */
    public static final String PEER_ADDRESS_ATTRIBUTE = "cc.tmp0.peerAddress";

    private static final String CF_CONNECTING_IP = "CF-Connecting-IP";
    private static final String X_FORWARDED_FOR = "X-Forwarded-For";
    private static final String X_REAL_IP = "X-Real-IP";

    // IPv4: 0-255 dotted quad
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$");

    // IPv6: hex digits and colons only (rules out host names before anything tries to parse them)
    private static final Pattern IPV6_PATTERN = Pattern.compile("^[0-9a-fA-F:]+$");

    /** One address range in CIDR notation. */
    private record Cidr(byte[] network, int prefixBits) {

        static Cidr parse(String text) {
            String value = text.strip();
            int slash = value.indexOf('/');
            InetAddress address = InetAddress.ofLiteral(slash < 0 ? value : value.substring(0, slash));
            byte[] bytes = address.getAddress();
            int bits = slash < 0 ? bytes.length * 8 : Integer.parseInt(value.substring(slash + 1));
            if (bits < 0 || bits > bytes.length * 8) {
                throw new IllegalArgumentException("Prefix length out of range: " + text);
            }
            return new Cidr(bytes, bits);
        }

        boolean contains(byte[] address) {
            if (address.length != network.length) {
                return false;
            }
            int fullBytes = prefixBits / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (address[i] != network[i]) {
                    return false;
                }
            }
            int rest = prefixBits % 8;
            if (rest == 0) {
                return true;
            }
            int mask = (0xFF << (8 - rest)) & 0xFF;
            return (address[fullBytes] & mask) == (network[fullBytes] & mask);
        }
    }

    /**
     * How far proxy headers are trusted.
     *
     * @param trustHeaders   false: only the connection's address counts
     * @param clientIpHeader the one header the proxy in front sets. Null leaves it to the usual
     *                       three (CF-Connecting-IP, X-Forwarded-For, X-Real-IP), which works for
     *                       the common setups but has to guess which of them the proxy wrote;
     *                       naming the header removes the guess.
     */
    public record ProxyTrust(boolean trustHeaders, String clientIpHeader, List<String> trustedProxies) {

        public ProxyTrust {
            clientIpHeader = clientIpHeader == null || clientIpHeader.isBlank() ? null : clientIpHeader.strip();
            trustedProxies = trustedProxies == null ? List.of() : List.copyOf(trustedProxies);
        }

        /** Parses a comma-separated list of addresses and CIDR ranges; blank entries are skipped. */
        public static List<String> parseRanges(String commaSeparated) {
            List<String> ranges = new ArrayList<>();
            if (commaSeparated != null) {
                for (String part : commaSeparated.split(",")) {
                    if (!part.isBlank()) {
                        Cidr.parse(part); // fail at startup, not on the first request
                        ranges.add(part.strip());
                    }
                }
            }
            return ranges;
        }

        static ProxyTrust fromEnvironment() {
            try {
                return new ProxyTrust("true".equalsIgnoreCase(System.getenv("TRUST_PROXY_HEADERS")),
                        System.getenv("CLIENT_IP_HEADER"), parseRanges(System.getenv("TRUSTED_PROXIES")));
            } catch (RuntimeException e) {
                log.error("TRUSTED_PROXIES is not a list of addresses or CIDR ranges; proxy headers stay untrusted", e);
                return new ProxyTrust(false, null, List.of());
            }
        }
    }

    private record Settings(ProxyTrust trust, List<Cidr> trustedPeers) {

        private static final List<Cidr> CLOUDFLARE = CLOUDFLARE_RANGES.stream().map(Cidr::parse).toList();

        static Settings of(ProxyTrust trust) {
            List<Cidr> peers = new ArrayList<>();
            LOCAL_RANGES.forEach(range -> peers.add(Cidr.parse(range)));
            peers.addAll(CLOUDFLARE);
            trust.trustedProxies().forEach(range -> peers.add(Cidr.parse(range)));
            return new Settings(trust, List.copyOf(peers));
        }

        boolean trustsPeer(String peer) {
            return isIn(trustedPeers, peer);
        }

        boolean isCloudflare(String address) {
            return isIn(CLOUDFLARE, address);
        }

        private static boolean isIn(List<Cidr> ranges, String text) {
            byte[] address = parse(text);
            if (address == null) {
                return false;
            }
            for (Cidr range : ranges) {
                if (range.contains(address)) {
                    return true;
                }
            }
            return false;
        }

        /**
         * The client according to an X-Forwarded-For header that a trusted proxy handed over.
         * Every proxy appends the address it was reached from, so the header is read from the
         * end: entries that are trusted proxies themselves are further hops, and the first one
         * that is not is the client. Whatever stands before that one was sent by the client and
         * means nothing. Null if the header gives no usable address.
         */
        String clientOf(String forwardedFor) {
            if (forwardedFor == null) {
                return null;
            }
            String[] entries = forwardedFor.split(",");
            String client = null;
            for (int i = entries.length - 1; i >= 0; i--) {
                String entry = entries[i].strip();
                if (!isValidIpFormat(entry)) {
                    break;
                }
                client = entry;
                if (!trustsPeer(entry)) {
                    break;
                }
            }
            return client;
        }
    }

    // From the environment until Spring configures it (ProxyTrustConfig), so that anything
    // running before the context is up behaves like the configured application
    private static volatile Settings settings = Settings.of(ProxyTrust.fromEnvironment());

    /** Applies the trust settings. Called once at startup, and by tests. */
    public static void configure(ProxyTrust trust) {
        settings = Settings.of(trust);
    }

    public static ProxyTrust currentTrust() {
        return settings.trust();
    }

    /**
     * A test for "is this address in one of these ranges". The ranges are addresses or CIDR
     * blocks as accepted by {@link ProxyTrust#parseRanges}; anything that is not an IP literal
     * matches nothing.
     *
     * @throws IllegalArgumentException for a range that cannot be parsed
     */
    public static Predicate<String> rangeMatcher(List<String> ranges) {
        List<Cidr> parsed = ranges.stream().map(Cidr::parse).toList();
        return ip -> {
            byte[] address = parse(ip);
            return address != null && parsed.stream().anyMatch(range -> range.contains(address));
        };
    }

    /** True for 127.0.0.0/8 and ::1. */
    public static boolean isLoopback(String ip) {
        return LOOPBACK.test(ip);
    }

    private static final Predicate<String> LOOPBACK = rangeMatcher(List.of("127.0.0.0/8", "::1/128"));

    /**
     * Validates IP address format using regex (no DNS lookup).
     */
    public static boolean isValidIpFormat(String ip) {
        if (ip == null || ip.isEmpty() || ip.length() > 45) {
            return false;
        }
        return IPV4_PATTERN.matcher(ip).matches() || (IPV6_PATTERN.matcher(ip).matches() && parse(ip) != null);
    }

    /**
     * The address the connection was really opened from: the reverse proxy for a proxied
     * request, never something a header said. This is what access decisions go by; for
     * counting clients use {@link #getClientIp}.
     */
    public static String peerAddress(HttpServletRequest request) {
        return request.getAttribute(PEER_ADDRESS_ATTRIBUTE) instanceof String peer ? peer : request.getRemoteAddr();
    }

    /**
     * The client of a request, as the key everything per-client uses: an IPv4 address as it
     * is, an IPv6 address as its /64 ({@code 2001:db8:1:2::/64}).
     */
    public static String getClientIp(HttpServletRequest request) {
        return clientKey(resolve(request));
    }

    /**
     * The key {@link #getClientIp} gives for an address, so that an address typed in by hand
     * (a team member blocking one from an abuse report) lands on the same client.
     */
    public static String clientKey(String ip) {
        if (ip == null) {
            return null;
        }
        byte[] address = parse(ip);
        if (address == null) {
            return ip; // not an address at all: leave it as it came
        }
        if (address.length == 4) {
            // One spelling per address, also for ::ffff:1.2.3.4
            return (address[0] & 0xFF) + "." + (address[1] & 0xFF) + "." + (address[2] & 0xFF) + "." + (address[3] & 0xFF);
        }
        StringBuilder key = new StringBuilder(24);
        for (int group = 0; group < 4; group++) {
            int value = ((address[group * 2] & 0xFF) << 8) | (address[group * 2 + 1] & 0xFF);
            key.append(Integer.toHexString(value)).append(':');
        }
        return key.append(":/64").toString();
    }

    private static String resolve(HttpServletRequest request) {
        String peer = request.getRemoteAddr();
        Settings current = settings;
        if (!current.trust().trustHeaders()) {
            return peer;
        }
        if (!current.trustsPeer(peer)) {
            warnAboutIgnoredHeaders(request, peer);
            return peer;
        }

        String only = current.trust().clientIpHeader();
        if (only != null) {
            String value = X_FORWARDED_FOR.equalsIgnoreCase(only)
                    ? current.clientOf(allValues(request, only))
                    : trimmed(request.getHeader(only));
            return isValidIpFormat(value) ? value : peer;
        }

        // No header was named, so the usual three are weighed against each other. A proxy
        // overwrites the headers it knows and passes the others on as the client sent them,
        // which is why the first one that happens to be present cannot simply be believed.
        String cfConnectingIp = trimmed(request.getHeader(CF_CONNECTING_IP));
        boolean cloudflareHeader = isValidIpFormat(cfConnectingIp);

        // Cloudflare sets CF-Connecting-IP on every request it forwards
        if (cloudflareHeader && current.isCloudflare(peer)) {
            return cfConnectingIp;
        }

        // What the proxy says it was reached from
        String seenByProxy = current.clientOf(allValues(request, X_FORWARDED_FOR));
        if (seenByProxy == null) {
            String xRealIp = trimmed(request.getHeader(X_REAL_IP));
            seenByProxy = isValidIpFormat(xRealIp) ? xRealIp : null;
        }
        if (seenByProxy != null) {
            // Reached through Cloudflare, the proxy holds a genuine CF-Connecting-IP. Reached
            // by anyone else, that header is something the client wrote itself.
            return cloudflareHeader && current.isCloudflare(seenByProxy) ? cfConnectingIp : seenByProxy;
        }

        // A proxy that reports nothing of its own: CF-Connecting-IP is all there is to go by
        return cloudflareHeader ? cfConnectingIp : peer;
    }

    private static final AtomicLong nextWarningAt = new AtomicLong();

    /**
     * A proxy that is neither local nor Cloudflare has to be named in TRUSTED_PROXIES, or all
     * its users would share its address. Said once an hour at most: the same line is also what
     * a client forging these headers produces.
     */
    private static void warnAboutIgnoredHeaders(HttpServletRequest request, String peer) {
        long now = System.currentTimeMillis();
        long due = nextWarningAt.get();
        if (now < due) {
            return;
        }
        if (request.getHeader(CF_CONNECTING_IP) == null && request.getHeader(X_REAL_IP) == null
                && request.getHeader(X_FORWARDED_FOR) == null) {
            return;
        }
        if (nextWarningAt.compareAndSet(due, now + 3_600_000L)) {
            log.warn("Ignored client address headers on a connection from {}, which is not a trusted proxy. "
                    + "If that is your reverse proxy or CDN, add it to TRUSTED_PROXIES; "
                    + "otherwise someone is sending forged headers.", peer);
        }
    }

    /**
     * A header as one comma-separated list, however many lines it was sent in. A proxy may
     * add its entry as a line of its own; read alone, the first line is the client's.
     */
    private static String allValues(HttpServletRequest request, String header) {
        java.util.Enumeration<String> lines = request.getHeaders(header);
        if (lines == null || !lines.hasMoreElements()) {
            return null;
        }
        String first = lines.nextElement();
        if (!lines.hasMoreElements()) {
            return first;
        }
        StringBuilder all = new StringBuilder(first);
        while (lines.hasMoreElements()) {
            all.append(',').append(lines.nextElement());
        }
        return all.toString();
    }

    private static String trimmed(String headerValue) {
        return headerValue == null ? null : headerValue.strip();
    }

    /** The address as bytes (4 or 16), or null if the text is not an IP literal. Never resolves names. */
    private static byte[] parse(String ip) {
        if (ip == null || ip.isEmpty()) {
            return null;
        }
        try {
            // An IPv4-mapped IPv6 literal (::ffff:1.2.3.4) comes back as the IPv4 address it stands for
            return InetAddress.ofLiteral(ip).getAddress();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
