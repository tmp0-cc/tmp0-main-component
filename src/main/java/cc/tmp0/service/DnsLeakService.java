package cc.tmp0.service;

import cc.tmp0.util.SecureTokenUtil;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

/**
 * The name server behind the DNS leak test. It is responsible for one zone of its own
 * ({@code DNS_TEST_ZONE}), and every name a test uses exists only for that test. Whoever asks for
 * the name is therefore a resolver working for that visitor.
 *
 * <p>No name below the zone has an address, so the browser never connects anywhere. Only names
 * this server has handed out are remembered, with the addresses that asked, in memory and for
 * {@link #KEEP}.
 */
@Service
@Slf4j
public class DnsLeakService {

    static final Duration KEEP = Duration.ofMinutes(10);
    /** Large resolvers ask from many addresses; several names per test show more of them. */
    static final int NAMES_PER_TEST = 6;
    private static final int TOKEN_LENGTH = 24;
    private static final int MAX_RESOLVERS_PER_TEST = 64;

    private static final Pattern HOST = Pattern.compile("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]*");
    private static final int TYPE_NS = 2;
    private static final int TYPE_SOA = 6;
    private static final int TTL_SECONDS = 60;
    private static final int REFUSED = 5;
    private static final int NO_SUCH_NAME = 3;

    private final String zone;
    private final String nameserver;
    private final int port;
    private final Cache<String, Set<String>> tests = Caffeine.newBuilder()
            .expireAfterWrite(KEEP).maximumSize(10_000).build();

    private volatile DatagramSocket socket;

    public DnsLeakService(@Value("${app.dns-test.zone:}") String zone,
                          @Value("${app.dns-test.nameserver:}") String nameserver,
                          @Value("${app.dns-test.port:5300}") int port) {
        this.zone = zone.strip().toLowerCase(Locale.ROOT);
        this.nameserver = nameserver.strip().toLowerCase(Locale.ROOT);
        this.port = port;
    }

    /** A test that cannot run is only missing from the tools page; it never keeps the site from starting. */
    @PostConstruct
    void open() {
        if (zone.isEmpty()) {
            return;
        }
        if (!HOST.matcher(zone).matches() || zone.length() > 200 || !HOST.matcher(nameserver).matches()
                || nameserver.endsWith("." + zone)) {
            log.error("DNS leak test is off: DNS_TEST_ZONE and DNS_TEST_NAMESERVER must be host names, "
                    + "and the name server must be outside the zone");
            return;
        }
        try {
            socket = new DatagramSocket(port);
        } catch (IOException e) {
            log.error("DNS leak test is off: cannot listen on UDP port {}", port, e);
            return;
        }
        Thread.ofVirtual().name("dns-leak-test").start(() -> serve(socket));
        log.info("DNS leak test answers for {} on UDP port {}", zone, port);
    }

    @PreDestroy
    void close() {
        if (socket != null) {
            socket.close();
        }
    }

    public boolean isEnabled() {
        return socket != null;
    }

    public String zone() {
        return zone;
    }

    /** Starts a test: the token to read it with. Its names are the token, a digit and the zone. */
    public String start() {
        String token = SecureTokenUtil.generateToken(TOKEN_LENGTH).toLowerCase(Locale.ROOT);
        tests.put(token, ConcurrentHashMap.newKeySet());
        return token;
    }

    public List<String> namesOf(String token) {
        return IntStream.range(0, NAMES_PER_TEST).mapToObj(i -> token + i + "." + zone).toList();
    }

    /** The addresses that asked for the names of a test; empty for one that is unknown or over. */
    public List<String> resolversOf(String token) {
        Set<String> resolvers = tests.getIfPresent(token);
        return resolvers == null ? List.of() : resolvers.stream().sorted().toList();
    }

    // shortcut: UDP only, answers never come near the size that needs TCP; add it if a resolver insists on it
    private void serve(DatagramSocket open) {
        byte[] buffer = new byte[1500];
        while (!open.isClosed()) {
            try {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                open.receive(packet);
                byte[] answer = answer(Arrays.copyOf(buffer, packet.getLength()), packet.getAddress().getHostAddress());
                if (answer != null) {
                    open.send(new DatagramPacket(answer, answer.length, packet.getSocketAddress()));
                }
            } catch (IOException | RuntimeException e) {
                log.debug("DNS leak test could not answer a packet", e); // anyone can send anything here
            }
        }
    }

    /** The answer to a DNS packet, or null for one that gets none. */
    byte[] answer(byte[] query, String from) {
        // Only plain questions, one per packet. Answering an answer could start a loop between two servers.
        if (query.length < 17 || (query[2] & 0xF8) != 0 || query[4] != 0 || query[5] != 1) {
            return null;
        }
        StringBuilder text = new StringBuilder();
        int at = 12;
        for (int size = query[at++]; size != 0; size = query[at++]) {
            if (size < 0 || size > 63 || at + size + 5 > query.length) { // the end of the name, type and class follow
                return null;
            }
            text.append(new String(query, at, size, StandardCharsets.ISO_8859_1)).append('.');
            at += size;
        }
        if (at + 4 > query.length || at - 12 > 255) {
            return null;
        }
        int type = (query[at] & 0xFF) << 8 | query[at + 1] & 0xFF;
        // Resolvers mix upper and lower case at random and expect it back, so the question is copied as it came
        String name = text.toString().toLowerCase(Locale.ROOT);
        boolean apex = name.equals(zone + ".");
        boolean below = name.endsWith("." + zone + ".");

        ByteArrayOutputStream out = new ByteArrayOutputStream(256);
        out.write(query, 0, at + 4);
        if (apex || below) {
            int zoneAt = at - zone.length() - 2;
            boolean direct = apex && (type == TYPE_NS || type == TYPE_SOA);
            byte[] data = apex && type == TYPE_NS ? wire(nameserver) : startOfAuthority(zoneAt);
            number(out, 0xC000 | zoneAt, 2);
            number(out, apex && type == TYPE_NS ? TYPE_NS : TYPE_SOA, 2);
            number(out, 1, 2);
            number(out, TTL_SECONDS, 4);
            number(out, data.length, 2);
            out.writeBytes(data);
            if (below) {
                remember(name.substring(0, name.length() - zone.length() - 2), from);
            }
            return header(out.toByteArray(), true, below ? NO_SUCH_NAME : 0, direct ? 1 : 0, direct ? 0 : 1);
        }
        return header(out.toByteArray(), false, REFUSED, 0, 0);
    }

    private void remember(String label, String from) {
        if (label.length() != TOKEN_LENGTH + 1) {
            return;
        }
        Set<String> resolvers = tests.getIfPresent(label.substring(0, TOKEN_LENGTH));
        if (resolvers != null && resolvers.size() < MAX_RESOLVERS_PER_TEST) {
            resolvers.add(from);
        }
    }

    private static byte[] header(byte[] packet, boolean authoritative, int code, int answers, int authorities) {
        packet[2] = (byte) (0x80 | (authoritative ? 0x04 : 0) | packet[2] & 0x01);
        packet[3] = (byte) code;
        Arrays.fill(packet, 6, 12, (byte) 0);
        packet[7] = (byte) answers;
        packet[9] = (byte) authorities;
        return packet;
    }

    private byte[] startOfAuthority(int zoneAt) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(wire(nameserver));
        byte[] contact = "hostmaster".getBytes(StandardCharsets.US_ASCII);
        out.write(contact.length);
        out.writeBytes(contact);
        number(out, 0xC000 | zoneAt, 2);
        for (int value : new int[] {1, 3600, 600, 86400, TTL_SECONDS}) { // serial, refresh, retry, expire, negative TTL
            number(out, value, 4);
        }
        return out.toByteArray();
    }

    private static byte[] wire(String host) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String label : host.split("\\.")) {
            out.write(label.length());
            out.writeBytes(label.getBytes(StandardCharsets.US_ASCII));
        }
        out.write(0);
        return out.toByteArray();
    }

    private static void number(ByteArrayOutputStream out, int value, int bytes) {
        for (int shift = (bytes - 1) * 8; shift >= 0; shift -= 8) {
            out.write(value >> shift);
        }
    }
}
