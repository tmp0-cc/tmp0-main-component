package cc.tmp0.security;

import cc.tmp0.analytics.StatsFormat;
import cc.tmp0.security.ClientSignals.Signal;
import cc.tmp0.security.ClientSignals.UploadKind;
import cc.tmp0.security.ClientSignals.UploadRef;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Remembers, per client, what could point to a bot, and recognises the patterns on demand.
 *
 * <p><b>What is kept.</b> A client is the HMAC hash of its address, never the address. For
 * each client this keeps hourly counters of the {@link Signal}s it caused and its recent
 * uploads (id, size, content fingerprint), so the team can see what a bot did and remove
 * it. Only clients that caused a signal or uploaded something are tracked at all; reading
 * pages leaves no trace here. Everything lives in memory, is pruned to the last
 * {@link #WINDOW} on every touch and is gone after a restart.
 *
 * <p><b>What is recognised.</b> Patterns are evaluated when the team page asks, not on every
 * request, so recording stays a cheap counter update. Each rule that fires adds a
 * {@link Finding} with a weight; the sum ranks the clients. The rules are deliberately
 * plain, so a team member can read a finding and check it rather than trust a number.
 */
@Service
public class BotPatternService {

    /** How far back anything is kept or considered. */
    public static final Duration WINDOW = Duration.ofHours(24);

    // Base thresholds. Each one is multiplied by app.detection.tolerance and rounded up, see
    // min(). The factor of a running server is private: whoever knows it can stay just below.
    static final int DUPLICATE_MIN = 3;
    static final int SAME_SIZE_MIN = 5;
    static final int BURST_MIN = 10;
    static final Duration BURST_SPAN = Duration.ofMinutes(1);
    static final int VOLUME_MIN = 100;
    static final int CADENCE_MIN_UPLOADS = 8;
    // A scheduler's gaps vary by a few percent, a little jitter included. People who happen
    // to keep a steady pace for a while still land around 15 to 20. A lower line is the lenient
    // direction here, so this one is divided by the tolerance.
    static final double CADENCE_MAX_VARIATION = 0.10;
    static final int LOOKUP_MISS_MIN = 15;
    static final int PROBE_MIN = 10;
    static final int AUTH_FAIL_MIN = 5;
    static final int RATE_LIMITED_MIN = 5;
    static final int REFUSED_MIN = 2;
    static final int SCRIPTED_MIN = 3;
    static final int BLOCKED_MIN = 10;
    /** Uploads of the same content, from anyone, before it is listed as repeated content. */
    static final int REPEATED_CONTENT_MIN = 3;

    /** Score from which a client is shown as medium or high risk. */
    static final int MEDIUM = 30;
    static final int HIGH = 60;

    // Memory bounds. A client weighs one unit plus one per remembered upload.
    private static final long MAX_WEIGHT = 200_000;
    private static final int MAX_UPLOADS_PER_CLIENT = 300;
    private static final int MAX_REFS_PER_CONTENT = 200;
    private static final int MAX_CLIENTS_PER_CONTENT = 100;
    private static final int MAX_PROBE_SAMPLES = 5;
    private static final int CADENCE_SAMPLE = 30;

    private static final StatsFormat FORMAT = new StatsFormat();

    private final Clock clock;
    private final double tolerance;
    private final Cache<String, ClientActivity> clients;
    private final Cache<String, ContentActivity> contents;

    @Autowired
    public BotPatternService(@Value("${app.detection.tolerance:1.0}") double tolerance) {
        this(Clock.systemUTC(), tolerance);
    }

    BotPatternService(Clock clock, double tolerance) {
        this.clock = clock;
        this.tolerance = tolerance;
        // expireAfterWrite with every update being a write: an entry goes 24 h after the
        // client's last activity. The pruning below is what enforces the window itself.
        this.clients = Caffeine.newBuilder()
                .maximumWeight(MAX_WEIGHT)
                .weigher((String key, ClientActivity value) -> value.weight)
                .expireAfterWrite(WINDOW)
                .build();
        this.contents = Caffeine.newBuilder()
                .maximumWeight(MAX_WEIGHT)
                .weigher((String key, ContentActivity value) -> value.weight)
                .expireAfterWrite(WINDOW)
                .build();
    }

    /** A base threshold with this server's tolerance applied. */
    int min(int base) {
        return (int) Math.ceil(base * tolerance);
    }

    // ==================== Recording ====================

    /** Adds what one request did. Requests without any signal or upload are ignored. */
    public void record(String client, ClientSignals.Collected collected) {
        if (client == null || collected == null || collected.isEmpty()) {
            return;
        }
        Instant now = clock.instant();
        List<Signal> signals = collected.signals();
        List<UploadRef> uploads = collected.uploads().stream()
                .map(u -> new UploadRef(u.kind(), u.id(), u.fingerprint(), u.size(), now))
                .toList();

        clients.asMap().compute(client, (key, existing) -> {
            ClientActivity activity = existing != null ? existing : new ClientActivity();
            activity.add(now, signals, uploads, collected.probeRoute());
            return activity;
        });
        for (UploadRef upload : uploads) {
            if (!upload.isContentHash()) {
                continue; // equal sizes mean nothing across different people
            }
            contents.asMap().compute(upload.fingerprint(), (key, existing) -> {
                ContentActivity content = existing != null ? existing : new ContentActivity(upload);
                content.add(client, upload, now);
                return content;
            });
        }
    }

    // ==================== Reading ====================

    /** Clients with at least one finding, highest score first. */
    public List<ClientAnalysis> suspiciousClients() {
        Instant now = clock.instant();
        List<ClientAnalysis> result = new ArrayList<>();
        clients.asMap().forEach((client, activity) -> {
            Snapshot snapshot = activity.snapshot(now);
            if (!snapshot.isEmpty()) {
                ClientAnalysis analysis = analyse(client, snapshot);
                if (!analysis.findings().isEmpty()) {
                    result.add(analysis);
                }
            }
        });
        result.sort(Comparator.comparingInt(ClientAnalysis::score).reversed()
                .thenComparing(ClientAnalysis::lastSeen, Comparator.reverseOrder()));
        return result;
    }

    /** One client's analysis, also when nothing about it is suspicious. */
    public Optional<ClientAnalysis> client(String client) {
        ClientActivity activity = client == null ? null : clients.getIfPresent(client);
        if (activity == null) {
            return Optional.empty();
        }
        Snapshot snapshot = activity.snapshot(clock.instant());
        return snapshot.isEmpty() ? Optional.empty() : Optional.of(analyse(client, snapshot));
    }

    /** Clients with any activity in the window. */
    public int trackedClients() {
        Instant now = clock.instant();
        return (int) clients.asMap().values().stream().filter(a -> !a.snapshot(now).isEmpty()).count();
    }

    /** Content uploaded at least {@link #REPEATED_CONTENT_MIN} times, by anyone, most often first. */
    public List<ContentAnalysis> repeatedContent() {
        Instant now = clock.instant();
        return contents.asMap().values().stream()
                .map(content -> content.snapshot(now))
                .flatMap(Optional::stream)
                .filter(content -> content.uploads() >= min(REPEATED_CONTENT_MIN))
                .sorted(Comparator.comparingInt(ContentAnalysis::uploads).reversed()
                        .thenComparing(ContentAnalysis::lastSeen, Comparator.reverseOrder()))
                .toList();
    }

    /** A client's remembered uploads, oldest first. */
    public List<UploadRef> uploadsOf(String client) {
        return client(client).map(ClientAnalysis::uploads).orElse(List.of());
    }

    /** Remembered uploads of one content, from every client. */
    public List<UploadRef> uploadsWith(String fingerprint) {
        ContentActivity content = fingerprint == null ? null : contents.getIfPresent(fingerprint);
        return content == null ? List.of() : content.snapshot(clock.instant()).map(ContentAnalysis::refs).orElse(List.of());
    }

    /**
     * Forgets everything about a client, findings included: the team judged it a false alarm.
     * It comes back only if it keeps doing what got it listed.
     *
     * @return false if nothing was known about it
     */
    public boolean forget(String client) {
        return client != null && clients.asMap().remove(client) != null;
    }

    /**
     * Drops remembered uploads that have been deleted, so the page stops offering to delete
     * them again. The counters stay: the uploads happened, and they are the evidence.
     */
    public void forgetUploads(Collection<String> ids) {
        if (ids.isEmpty()) {
            return;
        }
        Set<String> gone = Set.copyOf(ids);
        clients.asMap().values().forEach(activity -> activity.forget(gone));
        contents.asMap().values().forEach(content -> content.forget(gone));
    }

    // ==================== Analysis ====================

    /** Something about a client that a person would rarely do. */
    public record Finding(String code, String title, String detail, int weight) {}

    /** How many of each thing a client did in the window. {@code bytes} counts files only. */
    public record Activity(long files, long pastes, long bytes, long lookupMisses, long probes,
                           long authFails, long rateLimited, long refused, long scriptedWrites,
                           long blockedRequests, List<String> probeSamples) {
        public long uploads() {
            return files + pastes;
        }
    }

    /**
     * @param repeatedContent the readable content this client uploaded most often, when that
     *                        is a finding; the team can put it on the blocklist
     */
    public record ClientAnalysis(String client, int score, String level, List<Finding> findings,
                                 Activity activity, Instant firstSeen, Instant lastSeen,
                                 List<UploadRef> uploads, String repeatedContent) {}

    /** One piece of content uploaded repeatedly, across all clients. */
    public record ContentAnalysis(String fingerprint, UploadKind kind, long size, int uploads, int clients,
                                  Instant firstSeen, Instant lastSeen, List<UploadRef> refs) {}

    private ClientAnalysis analyse(String client, Snapshot s) {
        List<Finding> findings = new ArrayList<>();
        Activity activity = s.activity();

        // Same content again and again
        Map<String, Integer> perFingerprint = new HashMap<>();
        s.uploads().forEach(u -> perFingerprint.merge(u.fingerprint(), 1, Integer::sum));
        String topContent = null;
        int topContentCount = 0;
        String topSize = null;
        int topSizeCount = 0;
        for (var entry : perFingerprint.entrySet()) {
            boolean content = entry.getKey().startsWith(ClientSignals.CONTENT_PREFIX);
            if (content && entry.getValue() > topContentCount) {
                topContent = entry.getKey();
                topContentCount = entry.getValue();
            } else if (!content && entry.getValue() > topSizeCount) {
                topSize = entry.getKey();
                topSizeCount = entry.getValue();
            }
        }
        String repeatedContent = null;
        if (topContentCount >= min(DUPLICATE_MIN)) {
            repeatedContent = topContent;
            findings.add(new Finding("duplicate", "Same content uploaded " + topContentCount + " times",
                    kindOf(s.uploads(), topContent) + " " + shortHash(topContent),
                    Math.min(50, 30 + 5 * (topContentCount - min(DUPLICATE_MIN)))));
        }
        if (topSizeCount >= min(SAME_SIZE_MIN)) {
            long size = Long.parseLong(topSize.substring(ClientSignals.SIZE_PREFIX.length()));
            findings.add(new Finding("same-size", topSizeCount + " encrypted uploads of exactly the same size",
                    sizeLabel(s.uploads(), topSize, size) + ", most likely the same content each time", 20));
        }

        // Many uploads in a moment, many over the day, or at a machine's pace
        List<Instant> times = s.uploads().stream().map(UploadRef::at).sorted().toList();
        int burst = maxWithin(times, BURST_SPAN);
        if (burst >= min(BURST_MIN)) {
            findings.add(new Finding("burst", burst + " uploads within one minute",
                    "a person rarely manages more than a few", 25));
        }
        if (activity.uploads() >= min(VOLUME_MIN)) {
            findings.add(new Finding("volume", activity.uploads() + " uploads in 24 hours",
                    activity.files() == 0 ? "all of them pastes"
                            : activity.files() + " files with " + FORMAT.bytes(activity.bytes()) + " in total", 20));
        }
        Cadence cadence = cadence(times);
        if (cadence != null && cadence.variation() < CADENCE_MAX_VARIATION / tolerance) {
            findings.add(new Finding("cadence", "Uploads every " + human(cadence.mean()) + ", like clockwork",
                    "the gaps vary by only " + Math.round(cadence.variation() * 100) + "% over the last "
                            + cadence.samples() + " uploads", 25));
        }

        // Looking for things that are not there, or trying to get in
        if (activity.lookupMisses() >= min(LOOKUP_MISS_MIN)) {
            findings.add(new Finding("guessing", "Guessed " + activity.lookupMisses() + " links or delete tokens that do not exist",
                    "enumerating ids to find other people's uploads", 30));
        }
        if (activity.probes() >= min(PROBE_MIN)) {
            findings.add(new Finding("probing", "Asked for " + activity.probes() + " pages that do not exist",
                    activity.probeSamples().isEmpty() ? "scanning for known weak spots"
                            : "for example " + String.join(", ", activity.probeSamples()), 20));
        }
        if (activity.authFails() >= min(AUTH_FAIL_MIN)) {
            findings.add(new Finding("auth", activity.authFails() + " wrong passwords",
                    "trying to get into protected uploads", 30));
        }

        // Pushing against the limits
        if (activity.rateLimited() >= min(RATE_LIMITED_MIN)) {
            findings.add(new Finding("rate-limit", "Hit the rate limit " + activity.rateLimited() + " times",
                    "kept going after being slowed down", 15));
        }
        if (activity.refused() >= min(REFUSED_MIN)) {
            findings.add(new Finding("refused", activity.refused() + " uploads refused",
                    "blocklisted content, file policy or a false encryption claim", 25));
        }
        if (activity.scriptedWrites() >= min(SCRIPTED_MIN)) {
            findings.add(new Finding("scripted", activity.scriptedWrites() + " web form submissions from a script",
                    "the client calls itself a bot or HTTP library, yet uses the forms meant for browsers", 15));
        }
        if (activity.blockedRequests() >= min(BLOCKED_MIN)) {
            findings.add(new Finding("persistent", "Kept trying while blocked",
                    activity.blockedRequests() + " requests refused", 10));
        }

        findings.sort(Comparator.comparingInt(Finding::weight).reversed());
        int score = findings.stream().mapToInt(Finding::weight).sum();
        String level = score >= min(HIGH) ? "high" : score >= min(MEDIUM) ? "medium" : "low";
        return new ClientAnalysis(client, score, level, List.copyOf(findings), activity,
                s.firstSeen(), s.lastSeen(), s.uploads(), repeatedContent);
    }

    /** Most events inside any span of the given length. */
    static int maxWithin(List<Instant> sortedTimes, Duration span) {
        int best = 0;
        int start = 0;
        for (int end = 0; end < sortedTimes.size(); end++) {
            while (Duration.between(sortedTimes.get(start), sortedTimes.get(end)).compareTo(span) > 0) {
                start++;
            }
            best = Math.max(best, end - start + 1);
        }
        return best;
    }

    /** Mean gap and its relative spread over the most recent uploads; null with too few. */
    record Cadence(Duration mean, double variation, int samples) {}

    private Cadence cadence(List<Instant> sortedTimes) {
        if (sortedTimes.size() < min(CADENCE_MIN_UPLOADS)) {
            return null;
        }
        List<Instant> recent = sortedTimes.subList(Math.max(0, sortedTimes.size() - CADENCE_SAMPLE), sortedTimes.size());
        double[] gaps = new double[recent.size() - 1];
        double sum = 0;
        for (int i = 1; i < recent.size(); i++) {
            gaps[i - 1] = Duration.between(recent.get(i - 1), recent.get(i)).toMillis();
            sum += gaps[i - 1];
        }
        double mean = sum / gaps.length;
        if (mean < 1000) {
            return null; // a burst, not a rhythm; the burst rule covers it
        }
        double squares = 0;
        for (double gap : gaps) {
            squares += (gap - mean) * (gap - mean);
        }
        double deviation = Math.sqrt(squares / gaps.length);
        return new Cadence(Duration.ofMillis(Math.round(mean)), deviation / mean, recent.size());
    }

    private static String kindOf(List<UploadRef> uploads, String fingerprint) {
        return uploads.stream().filter(u -> u.fingerprint().equals(fingerprint)).findFirst()
                .map(u -> u.kind() == UploadKind.FILE ? "file" : "paste").orElse("content");
    }

    private static String sizeLabel(List<UploadRef> uploads, String fingerprint, long size) {
        boolean paste = uploads.stream().anyMatch(u -> u.fingerprint().equals(fingerprint) && u.kind() == UploadKind.PASTE);
        return paste ? FORMAT.count(size) + " characters each" : FORMAT.bytes(size) + " each";
    }

    /** First 12 hex digits of a content fingerprint. */
    public static String shortHash(String fingerprint) {
        if (fingerprint == null) {
            return "";
        }
        String hex = fingerprint.startsWith(ClientSignals.CONTENT_PREFIX)
                ? fingerprint.substring(ClientSignals.CONTENT_PREFIX.length()) : fingerprint;
        return hex.length() > 12 ? hex.substring(0, 12) : hex;
    }

    private static String human(Duration d) {
        long seconds = d.toSeconds();
        if (seconds < 90) {
            return seconds + " s";
        }
        if (seconds < 90 * 60) {
            return String.format(Locale.ROOT, "%.1f min", seconds / 60.0);
        }
        return String.format(Locale.ROOT, "%.1f h", seconds / 3600.0);
    }

    // ==================== Storage ====================

    /** What one client did in the window, copied out under its lock. */
    record Snapshot(Instant firstSeen, Instant lastSeen, Activity activity, List<UploadRef> uploads) {
        boolean isEmpty() {
            return firstSeen == null;
        }
    }

    private static final class HourBucket {
        final long hour;
        final Instant firstAt;
        final long[] counts = new long[Signal.values().length];
        long bytes;

        HourBucket(Instant at) {
            this.hour = at.getEpochSecond() / 3600;
            this.firstAt = at;
        }
    }

    /** Count of one content's uploads in one hour, for the content index. */
    private static final class HourCount {
        final long hour;
        final Instant firstAt;
        Instant lastAt;
        int count;

        HourCount(Instant at) {
            this.hour = at.getEpochSecond() / 3600;
            this.firstAt = at;
            this.lastAt = at;
        }
    }

    private static final class ClientActivity {
        private final ArrayDeque<HourBucket> hours = new ArrayDeque<>();
        private final ArrayDeque<UploadRef> uploads = new ArrayDeque<>();
        private final LinkedHashSet<String> probeSamples = new LinkedHashSet<>();
        private Instant lastSeen;
        volatile int weight = 1;

        synchronized void add(Instant now, List<Signal> signals, List<UploadRef> newUploads, String probeRoute) {
            prune(now);
            lastSeen = now;
            HourBucket bucket = hours.peekLast();
            if (bucket == null || bucket.hour != now.getEpochSecond() / 3600) {
                bucket = new HourBucket(now);
                hours.addLast(bucket);
            }
            for (Signal signal : signals) {
                bucket.counts[signal.ordinal()]++;
            }
            for (UploadRef upload : newUploads) {
                bucket.counts[(upload.kind() == UploadKind.FILE ? Signal.UPLOAD : Signal.PASTE).ordinal()]++;
                if (upload.kind() == UploadKind.FILE) {
                    bucket.bytes += upload.size(); // a paste's size is characters, not bytes
                }
                uploads.addLast(upload);
                if (uploads.size() > MAX_UPLOADS_PER_CLIENT) {
                    uploads.removeFirst();
                }
            }
            if (probeRoute != null) {
                probeSamples.remove(probeRoute);
                probeSamples.add(probeRoute);
                if (probeSamples.size() > MAX_PROBE_SAMPLES) {
                    probeSamples.remove(probeSamples.iterator().next());
                }
            }
            weight = 1 + uploads.size();
        }

        synchronized void forget(Set<String> ids) {
            if (uploads.removeIf(u -> ids.contains(u.id()))) {
                weight = 1 + uploads.size();
            }
        }

        synchronized Snapshot snapshot(Instant now) {
            prune(now);
            if (hours.isEmpty()) {
                return new Snapshot(null, null, null, List.of());
            }
            long[] counts = new long[Signal.values().length];
            long bytes = 0;
            for (HourBucket bucket : hours) {
                for (int i = 0; i < counts.length; i++) {
                    counts[i] += bucket.counts[i];
                }
                bytes += bucket.bytes;
            }
            Activity activity = new Activity(
                    counts[Signal.UPLOAD.ordinal()], counts[Signal.PASTE.ordinal()], bytes,
                    counts[Signal.LOOKUP_MISS.ordinal()], counts[Signal.PROBE.ordinal()],
                    counts[Signal.AUTH_FAIL.ordinal()], counts[Signal.RATE_LIMITED.ordinal()],
                    counts[Signal.REFUSED.ordinal()], counts[Signal.SCRIPTED_WRITE.ordinal()],
                    counts[Signal.BLOCKED.ordinal()], List.copyOf(probeSamples));
            return new Snapshot(hours.peekFirst().firstAt, lastSeen, activity, List.copyOf(uploads));
        }

        /** Drops everything older than the window; nothing outlives it. */
        private void prune(Instant now) {
            Instant cutoff = now.minus(WINDOW);
            long oldestHour = cutoff.getEpochSecond() / 3600;
            while (!hours.isEmpty() && hours.peekFirst().hour < oldestHour) {
                hours.removeFirst();
            }
            while (!uploads.isEmpty() && uploads.peekFirst().at().isBefore(cutoff)) {
                uploads.removeFirst();
            }
            if (hours.isEmpty()) {
                probeSamples.clear();
            }
            weight = 1 + uploads.size();
        }
    }

    private static final class ContentActivity {
        private final String fingerprint;
        private final UploadKind kind;
        private final long size;
        private final LinkedHashSet<String> clients = new LinkedHashSet<>();
        private final ArrayDeque<UploadRef> refs = new ArrayDeque<>();
        // Hourly counts rather than one timestamp per upload: a spam run can repeat one
        // file millions of times, and this must stay at most 25 entries regardless.
        private final ArrayDeque<HourCount> hours = new ArrayDeque<>();
        volatile int weight = 1;

        ContentActivity(UploadRef first) {
            this.fingerprint = first.fingerprint();
            this.kind = first.kind();
            this.size = first.size();
        }

        synchronized void add(String client, UploadRef ref, Instant now) {
            prune(now);
            HourCount hour = hours.peekLast();
            if (hour == null || hour.hour != now.getEpochSecond() / 3600) {
                hour = new HourCount(now);
                hours.addLast(hour);
            }
            hour.count++;
            hour.lastAt = now;
            clients.remove(client);
            clients.add(client);
            if (clients.size() > MAX_CLIENTS_PER_CONTENT) {
                clients.remove(clients.iterator().next());
            }
            refs.addLast(ref);
            if (refs.size() > MAX_REFS_PER_CONTENT) {
                refs.removeFirst();
            }
            weight = 1 + refs.size();
        }

        synchronized void forget(Set<String> ids) {
            if (refs.removeIf(r -> ids.contains(r.id()))) {
                weight = 1 + refs.size();
            }
        }

        synchronized Optional<ContentAnalysis> snapshot(Instant now) {
            prune(now);
            if (hours.isEmpty()) {
                return Optional.empty();
            }
            int uploads = hours.stream().mapToInt(h -> h.count).sum();
            return Optional.of(new ContentAnalysis(fingerprint, kind, size, uploads, clients.size(),
                    hours.peekFirst().firstAt, hours.peekLast().lastAt, List.copyOf(refs)));
        }

        private void prune(Instant now) {
            Instant cutoff = now.minus(WINDOW);
            long oldestHour = cutoff.getEpochSecond() / 3600;
            while (!hours.isEmpty() && hours.peekFirst().hour < oldestHour) {
                hours.removeFirst();
            }
            while (!refs.isEmpty() && refs.peekFirst().at().isBefore(cutoff)) {
                refs.removeFirst();
            }
            if (hours.isEmpty()) {
                clients.clear();
            }
            weight = 1 + refs.size();
        }
    }
}
