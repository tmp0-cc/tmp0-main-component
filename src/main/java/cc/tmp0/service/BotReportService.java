package cc.tmp0.service;

import cc.tmp0.dto.BotReport;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.repository.UploadedFileRepository.StoredDuplicate;
import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.BotPatternService;
import cc.tmp0.security.BotPatternService.ClientAnalysis;
import cc.tmp0.security.BotPatternService.ContentAnalysis;
import cc.tmp0.security.ClientSignals;
import cc.tmp0.security.ClientSignals.UploadKind;
import cc.tmp0.security.ClientSignals.UploadRef;
import cc.tmp0.security.HashBlocklistService;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.util.IpUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The bot pattern tab: what {@link BotPatternService} recognised, joined with the blocks in
 * force and the duplicates in the database, and the measures the team can take from there.
 *
 * <p>Every measure is logged with the client's short id only. Deleting content goes through
 * the regular delete paths, so the transparency log and the statistics see it like any other
 * admin deletion.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class BotReportService {

    private static final Pattern HEX_64 = Pattern.compile("[0-9a-f]{64}");
    /** Rows per page in the clients and blocks tables. */
    static final int PAGE_SIZE = 10;
    /** Ticked clients per action; a page shows ten, so anything near this is not from the page. */
    private static final int MAX_TICKED = 100;
    private static final List<String> LEVELS = List.of("high", "medium", "low");
    private static final int MAX_CONTENT = 30;
    private static final int STORED_DUPLICATE_MIN = 3;

    /** The durations the team can choose, by the value the form sends. */
    public static final Map<String, Duration> DURATIONS = new LinkedHashMap<>();

    static {
        DURATIONS.put("1h", Duration.ofHours(1));
        DURATIONS.put("24h", Duration.ofHours(24));
        DURATIONS.put("7d", Duration.ofDays(7));
        DURATIONS.put("restart", null);
    }

    private final BotPatternService patterns;
    private final AbuseDetectionService abuse;
    private final RateLimiterService rateLimiter;
    private final UploadedFileRepository fileRepository;
    private final HashBlocklistService blocklist;
    private final FileStorageService fileStorage;
    private final SnippetService snippets;

    // ==================== Report ====================

    /**
     * @param level      high, medium or low; anything else shows every level
     * @param page       page of the clients table, clamped to the pages there are
     * @param blocksPage page of the blocks table, likewise
     */
    public BotReport report(String level, int page, int blocksPage) {
        String filter = levelOf(level);
        List<ClientAnalysis> suspicious = patterns.suspiciousClients();
        return new BotReport(
                LocalDateTime.now(),
                BotPatternService.WINDOW.toHours(),
                patterns.trackedClients(),
                suspicious.size(),
                countLevel(suspicious, "high"),
                countLevel(suspicious, "medium"),
                countLevel(suspicious, "low"),
                filter,
                // Only the rows on the page are looked up further (blocks, abuse score, blocklist)
                page(matching(suspicious, filter), page, this::client),
                repeatedContent(),
                page(abuse.activeBlocks(), blocksPage, BotReportService::block));
    }

    /** The level filter as the page uses it: one of {@link #LEVELS}, or "all". */
    public static String levelOf(String level) {
        return level != null && LEVELS.contains(level) ? level : "all";
    }

    private static List<ClientAnalysis> matching(List<ClientAnalysis> clients, String level) {
        return "all".equals(level) ? clients : clients.stream().filter(c -> level.equals(c.level())).toList();
    }

    private static int countLevel(List<ClientAnalysis> clients, String level) {
        return (int) clients.stream().filter(c -> level.equals(c.level())).count();
    }

    /** One page of {@code all}, mapping only its own rows; a page out of range becomes the nearest one. */
    static <T, R> BotReport.Page<R> page(List<T> all, int requested, Function<T, R> map) {
        int pages = Math.max(1, (all.size() + PAGE_SIZE - 1) / PAGE_SIZE);
        int number = Math.min(Math.max(1, requested), pages);
        List<R> items = all.subList((number - 1) * PAGE_SIZE, Math.min(all.size(), number * PAGE_SIZE))
                .stream().map(map).toList();
        return new BotReport.Page<>(items, number, pages, all.size());
    }

    /**
     * The clients a measure is for: the ticked ones, or every suspicious client the level filter
     * shows. The latter is worked out now, so it can differ slightly from the page as rendered.
     * Every id is checked before anything is done, so one bad id changes nothing.
     */
    public List<String> targets(List<String> ticked, boolean allMatching, String level) {
        List<String> ids = allMatching
                ? matching(patterns.suspiciousClients(), levelOf(level)).stream().map(ClientAnalysis::client).toList()
                : ticked == null ? List.of() : ticked.stream().distinct().toList();
        if (ids.isEmpty()) {
            throw new IllegalArgumentException(allMatching ? "No client matches the filter." : "Tick at least one client.");
        }
        if (!allMatching && ids.size() > MAX_TICKED) {
            throw new IllegalArgumentException("At most " + MAX_TICKED + " clients at once.");
        }
        ids.forEach(BotReportService::requireHash);
        return ids;
    }

    private BotReport.Client client(ClientAnalysis c) {
        long files = c.uploads().stream().filter(u -> u.kind() == UploadKind.FILE).count();
        long pastes = c.uploads().size() - files;
        String repeated = c.repeatedContent() == null ? null
                : c.repeatedContent().substring(ClientSignals.CONTENT_PREFIX.length());
        boolean repeatedIsFile = c.uploads().stream()
                .anyMatch(u -> u.fingerprint().equals(c.repeatedContent()) && u.kind() == UploadKind.FILE);
        return new BotReport.Client(c.client(), AbuseDetectionService.shortId(c.client()), c.score(), c.level(),
                c.findings(), c.activity(), local(c.firstSeen()), local(c.lastSeen()),
                abuse.findBlock(c.client()).map(BotReportService::block).orElse(null),
                abuse.getAbuseScore(c.client()), files, pastes,
                repeated, repeatedIsFile, repeated != null && blocklist.find(repeated).isPresent());
    }

    /**
     * Repeated content from both sources: what the tracking saw uploaded in the window, and
     * what the database holds several copies of now. One row per hash.
     */
    private List<BotReport.Content> repeatedContent() {
        Map<String, BotReport.Content> rows = new LinkedHashMap<>();
        List<ContentAnalysis> seen = patterns.repeatedContent();

        List<String> seenHashes = seen.stream().map(c -> hexOf(c.fingerprint())).toList();
        Map<String, StoredDuplicate> stored = new LinkedHashMap<>();
        if (!seenHashes.isEmpty()) {
            fileRepository.storedCopiesOf(seenHashes).forEach(d -> stored.put(d.getHash(), d));
        }
        for (ContentAnalysis c : seen) {
            String hash = hexOf(c.fingerprint());
            StoredDuplicate copies = stored.get(hash);
            long pastes = c.refs().stream().filter(r -> r.kind() == UploadKind.PASTE).count();
            rows.put(hash, new BotReport.Content(hash, BotPatternService.shortHash(hash), c.kind() == UploadKind.FILE,
                    c.size(), c.uploads(), c.clients(), local(c.firstSeen()), local(c.lastSeen()),
                    copies == null ? 0 : copies.getCopies(), pastes, blocklist.find(hash).isPresent()));
        }
        for (StoredDuplicate d : fileRepository.storedDuplicates(LocalDateTime.now(), STORED_DUPLICATE_MIN, MAX_CONTENT)) {
            rows.putIfAbsent(d.getHash(), new BotReport.Content(d.getHash(), BotPatternService.shortHash(d.getHash()),
                    true, d.getCopies() > 0 ? d.getBytes() / d.getCopies() : 0, 0, 0, d.getFirstAt(), d.getLastAt(),
                    d.getCopies(), 0, blocklist.find(d.getHash()).isPresent()));
        }
        return rows.values().stream().limit(MAX_CONTENT).toList();
    }

    private static BotReport.Block block(AbuseDetectionService.Block b) {
        return new BotReport.Block(b.clientHash(), AbuseDetectionService.shortId(b.clientHash()), b.source(),
                b.reason(), b.by(), local(b.since()), local(b.until()));
    }

    // ==================== Measures ====================

    /** @return the short id of the blocked client */
    public String block(String clientHash, String duration, String reason, String by) {
        requireHash(clientHash);
        abuse.block(clientHash, durationOf(duration), reason, by);
        return AbuseDetectionService.shortId(clientHash);
    }

    /**
     * Blocks clients from the table. Only ever lengthens: a client already blocked at least as
     * long keeps its block, reason and author, so blocking many at once cannot cut short a
     * colleague's block. To shorten one, unblock it first.
     *
     * @return how many were blocked; the rest were blocked at least as long already
     */
    public int blockAll(List<String> clientHashes, String duration, String reason, String by) {
        Duration length = durationOf(duration);
        Instant until = length == null ? null : Instant.now().plus(length);
        int blocked = 0;
        for (String client : clientHashes) {
            requireHash(client);
            boolean longer = abuse.findBlock(client)
                    .filter(b -> b.until() == null || (until != null && !b.until().isBefore(until)))
                    .isPresent();
            if (!longer) {
                abuse.block(client, length, reason, by);
                blocked++;
            }
        }
        return blocked;
    }

    /**
     * Blocks an address the team knows from elsewhere, such as an abuse report. It is hashed
     * on the spot with the same key as every request, and only the hash is kept.
     *
     * @return the short id the address appears under
     */
    public String blockAddress(String address, String duration, String reason, String by) {
        String ip = address == null ? "" : address.strip();
        if (!IpUtils.isValidIpFormat(ip)) {
            throw new IllegalArgumentException("That is not an IPv4 or IPv6 address.");
        }
        // The same key a request from that address gets, so an IPv6 block covers its /64
        return block(rateLimiter.hashIp(IpUtils.clientKey(ip)), duration, reason, by);
    }

    public boolean unblock(String clientHash) {
        requireHash(clientHash);
        return abuse.unblock(clientHash);
    }

    /**
     * Deletes a client's entry and findings, and its abuse score with them, so a false alarm
     * neither stays listed nor turns into an automatic block. A block in force stays.
     *
     * @return false if the client was not listed any more
     */
    public boolean dismiss(String clientHash, String by) {
        requireHash(clientHash);
        abuse.resetScore(clientHash);
        boolean known = patterns.forget(clientHash);
        if (known) {
            log.info("Team ({}) dismissed the bot findings for {}", by, AbuseDetectionService.shortId(clientHash));
        }
        return known;
    }

    public record Purged(int files, int pastes) {
        public int total() {
            return files + pastes;
        }
    }

    /** Deletes everything the client uploaded in the tracking window that still exists. */
    public Purged purgeClient(String clientHash, String by) {
        requireHash(clientHash);
        Purged purged = delete(patterns.uploadsOf(clientHash), List.of());
        log.warn("Team ({}) deleted {} file(s) and {} paste(s) uploaded by {}",
                by, purged.files(), purged.pastes(), AbuseDetectionService.shortId(clientHash));
        return purged;
    }

    /**
     * Puts content on the upload blocklist (files only; the blocklist does not cover pastes)
     * and deletes every copy: those stored in the database, whoever uploaded them, and the
     * pastes the tracking remembers.
     */
    public Purged blockContent(String hash, String by) {
        requireHash(hash);
        List<UploadRef> remembered = patterns.uploadsWith(ClientSignals.CONTENT_PREFIX + hash);
        boolean pasteOnly = !remembered.isEmpty() && remembered.stream().allMatch(r -> r.kind() == UploadKind.PASTE);
        if (!pasteOnly) {
            try {
                blocklist.addToBlocklist(hash, "Uploaded repeatedly by a bot, blocked by " + by + " from the team page");
            } catch (IOException e) {
                throw new UncheckedIOException("Could not write the blocklist", e);
            }
        }
        Purged purged = delete(remembered, fileRepository.findFileIdsByContentHash(hash));
        log.warn("Team ({}) blocked content {} and deleted {} file(s) and {} paste(s)",
                by, BotPatternService.shortHash(hash), purged.files(), purged.pastes());
        return purged;
    }

    private Purged delete(List<UploadRef> remembered, List<String> moreFileIds) {
        List<String> fileIds = new ArrayList<>(moreFileIds);
        List<String> pasteIds = new ArrayList<>();
        for (UploadRef ref : remembered) {
            List<String> target = ref.kind() == UploadKind.FILE ? fileIds : pasteIds;
            if (!target.contains(ref.id())) {
                target.add(ref.id());
            }
        }
        int files = 0;
        for (String id : fileIds) {
            if (fileStorage.deleteFile(id)) {
                files++;
            }
        }
        int pastes = 0;
        for (String id : pasteIds) {
            if (snippets.deleteByToken(id, null)) { // no token: the admin path
                pastes++;
            }
        }
        List<String> gone = new ArrayList<>(fileIds);
        gone.addAll(pasteIds);
        patterns.forgetUploads(gone);
        return new Purged(files, pastes);
    }

    // ==================== Helpers ====================

    private static Duration durationOf(String key) {
        String normalized = key == null ? "" : key.strip().toLowerCase(Locale.ROOT);
        if (!DURATIONS.containsKey(normalized)) {
            throw new IllegalArgumentException("Unknown block duration: " + key);
        }
        return DURATIONS.get(normalized);
    }

    private static void requireHash(String value) {
        if (value == null || !HEX_64.matcher(value).matches()) {
            throw new IllegalArgumentException("Not a valid client or content id.");
        }
    }

    private static String hexOf(String fingerprint) {
        return fingerprint.substring(ClientSignals.CONTENT_PREFIX.length());
    }

    private static LocalDateTime local(Instant instant) {
        return instant == null ? null : LocalDateTime.ofInstant(instant, ZoneId.systemDefault());
    }
}
