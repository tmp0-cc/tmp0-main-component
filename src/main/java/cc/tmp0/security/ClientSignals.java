package cc.tmp0.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Collects what one request did that could point to a bot, for {@link BotPatternService}.
 *
 * <p>The evidence is spread over the code base: a wrong password is noticed in one
 * controller, a guessed link in a brute-force guard, a refused upload deep in the storage
 * service. Rather than handing the client's identity to every one of those places, they
 * only note <em>what</em> happened on the current request, and
 * {@link cc.tmp0.config.ClientGuardFilter} attaches the client's hashed address and hands
 * the whole request over in one call when it completes.
 *
 * <p>Every method is a no-op outside a web request (scheduled jobs, async virus scans), so
 * callers never have to check where they run.
 */
public final class ClientSignals {

    private ClientSignals() {
    }

    /** Request attribute holding the {@link Collected} of the current request. */
    public static final String ATTRIBUTE = ClientSignals.class.getName() + ".collected";

    /** Something a request did that, repeated, looks like a bot. */
    public enum Signal {
        /** A file was stored. Recorded through {@link #upload}, never {@link #mark}. */
        UPLOAD,
        /** A paste was created. Recorded through {@link #upload}, never {@link #mark}. */
        PASTE,
        /** A download link or delete token that does not exist: guessing. */
        LOOKUP_MISS,
        /** A path that does not exist on this site, such as /wp-login.php: probing. */
        PROBE,
        /** A wrong password. */
        AUTH_FAIL,
        /** Refused by the rate limiter. */
        RATE_LIMITED,
        /** An upload refused by the hash blocklist, an upload pattern, the file policy or a broken encryption claim. */
        REFUSED,
        /** A write to the web forms (not the API) from a client that calls itself a script. */
        SCRIPTED_WRITE,
        /** A request refused because the client is blocked. */
        BLOCKED
    }

    public enum UploadKind { FILE, PASTE }

    /**
     * One stored upload, remembered so the team can remove everything a bot uploaded.
     *
     * @param fingerprint "sha256:&lt;hex&gt;" for content the server can read, "size:&lt;n&gt;"
     *                    for encrypted uploads, whose ciphertext differs every time
     */
    public record UploadRef(UploadKind kind, String id, String fingerprint, long size, Instant at) {
        public boolean isContentHash() {
            return fingerprint != null && fingerprint.startsWith(CONTENT_PREFIX);
        }
    }

    public static final String CONTENT_PREFIX = "sha256:";
    public static final String SIZE_PREFIX = "size:";

    /** What the current request did. Thread-safe: a request may fan out to other threads. */
    public static final class Collected {
        private final List<Signal> signals = Collections.synchronizedList(new ArrayList<>());
        private final List<UploadRef> uploads = Collections.synchronizedList(new ArrayList<>());
        private volatile String probeRoute;

        public void mark(Signal signal) {
            signals.add(signal);
        }

        public boolean has(Signal signal) {
            return signals.contains(signal);
        }

        public void upload(UploadKind kind, String id, String fingerprint, long size) {
            if (id != null && fingerprint != null) {
                uploads.add(new UploadRef(kind, id, fingerprint, size, Instant.now()));
            }
        }

        public void probe(String route) {
            probeRoute = route;
            mark(Signal.PROBE);
        }

        public List<Signal> signals() {
            synchronized (signals) {
                return List.copyOf(signals);
            }
        }

        public List<UploadRef> uploads() {
            synchronized (uploads) {
                return List.copyOf(uploads);
            }
        }

        public String probeRoute() {
            return probeRoute;
        }

        public boolean isEmpty() {
            return signals.isEmpty() && uploads.isEmpty();
        }
    }

    /** Starts collecting for a request. Called once per request by the filter. */
    public static Collected open(HttpServletRequest request) {
        Collected collected = new Collected();
        request.setAttribute(ATTRIBUTE, collected);
        return collected;
    }

    /** Notes a signal on the current request. */
    public static void mark(Signal signal) {
        current().ifPresent(c -> c.mark(signal));
    }

    /** Notes a stored upload on the current request. */
    public static void upload(UploadKind kind, String id, String fingerprint, long size) {
        current().ifPresent(c -> c.upload(kind, id, fingerprint, size));
    }

    /** Fingerprint of readable content, from its SHA-256 in hex. */
    public static String contentFingerprint(String sha256Hex) {
        return sha256Hex == null || sha256Hex.isBlank() ? null : CONTENT_PREFIX + sha256Hex.toLowerCase(Locale.ROOT);
    }

    /** Fingerprint of readable text. */
    public static String textFingerprint(String text) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return CONTENT_PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    /**
     * Fingerprint of encrypted content. Equal sizes are a weak hint on their own, so it is
     * only ever compared within one client, never across the whole service.
     */
    public static String sizeFingerprint(long size) {
        return SIZE_PREFIX + size;
    }

    private static Optional<Collected> current() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes == null) {
            return Optional.empty();
        }
        Object collected = attributes.getAttribute(ATTRIBUTE, RequestAttributes.SCOPE_REQUEST);
        return collected instanceof Collected c ? Optional.of(c) : Optional.empty();
    }
}
