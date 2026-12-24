package cc.tmp0.service;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.analytics.Dimensions;
import cc.tmp0.analytics.StatsFormat;
import cc.tmp0.config.StorageConfig;
import cc.tmp0.controller.ToolController;
import cc.tmp0.dto.BlogPost;
import cc.tmp0.dto.TeamStats;
import cc.tmp0.repository.AnalyticsEventRepository;
import cc.tmp0.repository.AnalyticsEventRepository.DimensionCount;
import cc.tmp0.repository.AnalyticsEventRepository.DimensionWindows;
import cc.tmp0.repository.AnalyticsEventRepository.ToolWindows;
import cc.tmp0.repository.AnalyticsEventRepository.WindowedCount;
import cc.tmp0.repository.DiscordUserRepository;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static cc.tmp0.analytics.AnalyticsEventType.*;

/**
 * Assembles the team statistics page from two independent sources.
 *
 * <p>Windowed rows come from {@code analytics_events}; live figures are counted
 * straight from the content tables. Keeping both matters: the event log cannot
 * describe anything that happened before it existed, and the content tables cannot
 * describe anything that has since been deleted. Neither alone answers "how busy
 * were we, and what is here now".
 *
 * <p>Cost per page load is bounded and small: one grouped scan of the event table
 * over 30 days, two whole-table aggregates, six breakdown queries, two bucketed
 * series and one grouped scan each of the blog views and the tool page views. No per-row
 * work and no N+1.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class TeamStatsService {

    private final AnalyticsEventRepository analyticsRepository;
    private final UploadedFileRepository fileRepository;
    private final SnippetRepository snippetRepository;
    private final DiscordUserRepository discordUserRepository;
    private final TransferSignalingHandler transferSignalingHandler;
    private final AnalyticsService analyticsService;
    private final StorageConfig storageConfig;
    private final BlogService blogService;
    private final DnsLeakService dnsLeakService;
    private final StatsFormat format;

    private static final int TOP_N = 8;
    private static final DateTimeFormatter HOUR_LABEL = DateTimeFormatter.ofPattern("HH:mm");
    private static final DateTimeFormatter DAY_LABEL = DateTimeFormatter.ofPattern("dd.MM.");

    /** Event types plotted on the activity chart, in legend order, with each line's colour. */
    private static final Map<AnalyticsEventType, String> CHART_LINES = new LinkedHashMap<>();

    static {
        CHART_LINES.put(FILE_UPLOAD, "#60a5fa");
        CHART_LINES.put(FILE_DOWNLOAD, "#4ade80");
        CHART_LINES.put(SNIPPET_CREATE, "#c084fc");
        CHART_LINES.put(PAGE_VIEW, "#fbbf24");
    }

    @Transactional(readOnly = true)
    public TeamStats collect() {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime w1h = now.minusHours(1);
        LocalDateTime w8h = now.minusHours(8);
        LocalDateTime w2d = now.minusDays(2);
        LocalDateTime w7d = now.minusDays(7);
        LocalDateTime w14d = now.minusDays(14);
        LocalDateTime w30d = now.minusDays(30);

        LocalDateTime since = analyticsRepository.findEarliestEvent();
        // A week-over-week comparison needs both weeks on record; with a shorter
        // history the earlier week is partly empty and every trend would read as growth.
        boolean twoFullWeeks = since != null && !since.isAfter(w14d);

        Map<AnalyticsEventType, Windows> windows = loadWindows(w1h, w8h, w2d, w7d, w14d, w30d);
        List<DimensionCount> logins = analyticsRepository.topDimensions(LOGIN.name(), w30d, TOP_N);

        var fileSnap = fileRepository.snapshot(now, now.plusHours(1), now.plusDays(1));
        var snippetSnap = snippetRepository.snapshot(now, now.plusDays(1));
        TeamStats.Series daily = buildSeries("Last 30 days", "day", w30d, DAY_LABEL);

        return new TeamStats(
                now,
                since,
                analyticsService.isEnabled(),
                analyticsService.droppedCount(),
                buildSections(windows, twoFullWeeks),
                buildLive(fileSnap, snippetSnap, w30d),
                buildBreakdowns(now, w7d, w30d, logins),
                buildSeries("Last 48 hours", "hour", now.minusHours(48), HOUR_LABEL),
                daily,
                buildBlog(w1h, w8h, w2d, w7d, w30d),
                buildTools(w1h, w8h, w2d, w7d, w30d),
                buildKpis(windows, logins, daily, since, now),
                buildRhythms(since, now, w30d)
        );
    }

    // ------------------------------------------------------------------
    // Key figures
    // ------------------------------------------------------------------

    /**
     * Ratios that say more than any single count: how big a typical upload is, whether
     * files get fetched after being uploaded, how often a transfer finds its receiver.
     * All over the last 30 days, so a single busy hour cannot swing them.
     */
    private List<TeamStats.Kpi> buildKpis(Map<AnalyticsEventType, Windows> w, List<DimensionCount> logins,
                                          TeamStats.Series daily, LocalDateTime since, LocalDateTime now) {
        long uploads = count30d(w, FILE_UPLOAD);
        long uploadBytes = bytes30d(w, FILE_UPLOAD);
        long downloads = count30d(w, FILE_DOWNLOAD);
        long downloadBytes = bytes30d(w, FILE_DOWNLOAD);
        long paired = count30d(w, TRANSFER_COMPLETED);
        long rooms = paired + count30d(w, TRANSFER_ABANDONED);
        long pastes = count30d(w, SNIPPET_CREATE);
        long pasteReads = count30d(w, SNIPPET_VIEW);
        long refused = count30d(w, VIRUS_BLOCKED) + count30d(w, UPLOAD_REJECTED);
        long loginCount = logins.stream().mapToLong(DimensionCount::getCount).sum();
        long returning = logins.stream().filter(l -> "returning".equals(l.getLabel()))
                .mapToLong(DimensionCount::getCount).sum();
        double days = daysCovered(since, now);

        List<TeamStats.Kpi> kpis = new ArrayList<>();
        kpis.add(new TeamStats.Kpi("Avg upload size", divide(uploadBytes, uploads), "bytes",
                format.count(uploads) + " uploads"));
        kpis.add(new TeamStats.Kpi("Downloads per upload", divide(downloads, uploads), "ratio",
                format.count(downloads) + " downloads"));
        kpis.add(new TeamStats.Kpi("Served per day", days > 0 && downloads > 0 ? downloadBytes / days : null, "bytes",
                format.bytes(downloadBytes) + " in " + format.count(Math.round(Math.ceil(days))) + " day(s)"));
        kpis.add(new TeamStats.Kpi("Transfers paired", percentOf(paired, rooms), "percent",
                format.count(paired) + " of " + format.count(rooms) + " rooms got a receiver"));
        kpis.add(new TeamStats.Kpi("Reads per paste", divide(pasteReads, pastes), "ratio",
                format.count(pasteReads) + " reads, " + format.count(pastes) + " new"));
        kpis.add(new TeamStats.Kpi("Uploads refused", percentOf(refused, uploads + refused), "percent",
                format.count(refused) + " blocked by scanner or policy"));
        kpis.add(new TeamStats.Kpi("Returning logins", percentOf(returning, loginCount), "percent",
                format.count(returning) + " of " + format.count(loginCount) + " sign-ins"));
        kpis.add(busiestDay(daily));
        return kpis;
    }

    /** The day of the last 30 with the most page views. */
    private TeamStats.Kpi busiestDay(TeamStats.Series daily) {
        String pageViews = prettify(PAGE_VIEW.name());
        List<Long> values = daily.lines().stream().filter(l -> l.label().equals(pageViews))
                .findFirst().map(TeamStats.Series.Line::values).orElse(List.of());
        int best = -1;
        for (int i = 0; i < values.size(); i++) {
            if (values.get(i) > 0 && (best < 0 || values.get(i) >= values.get(best))) {
                best = i; // >= so a tie goes to the more recent day
            }
        }
        if (best < 0) {
            return new TeamStats.Kpi("Busiest day", null, "count", "page views, no traffic yet");
        }
        return new TeamStats.Kpi("Busiest day", (double) values.get(best), "count",
                "page views on " + daily.labels().get(best));
    }

    private long count30d(Map<AnalyticsEventType, Windows> w, AnalyticsEventType type) {
        return w.getOrDefault(type, Windows.ZERO).count().d30();
    }

    private long bytes30d(Map<AnalyticsEventType, Windows> w, AnalyticsEventType type) {
        return w.getOrDefault(type, Windows.ZERO).bytes().d30();
    }

    private static Double divide(long value, long by) {
        return by > 0 ? (double) value / by : null;
    }

    private static Double percentOf(long part, long whole) {
        return whole > 0 ? part * 100.0 / whole : null;
    }

    /**
     * Days of the 30-day window that the event history actually covers. At least one: an
     * hour of history divided as a fraction of a day would extrapolate it into a full day.
     */
    private static double daysCovered(LocalDateTime since, LocalDateTime now) {
        if (since == null) {
            return 0;
        }
        double days = Duration.between(since, now).toMinutes() / (24.0 * 60);
        return Math.max(1.0, Math.min(30.0, days));
    }

    // ------------------------------------------------------------------
    // Rhythm
    // ------------------------------------------------------------------

    /** Lines on the rhythm charts: who shows up when. */
    private static final Map<AnalyticsEventType, String> RHYTHM_LINES = new LinkedHashMap<>();

    static {
        RHYTHM_LINES.put(PAGE_VIEW, "#fbbf24");
        RHYTHM_LINES.put(FILE_UPLOAD, "#60a5fa");
        RHYTHM_LINES.put(FILE_DOWNLOAD, "#4ade80");
    }

    private static final List<String> WEEKDAYS =
            List.of("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday");

    /**
     * Activity by hour of day and by weekday, as averages: the hour chart divides by the
     * number of days covered, the weekday chart by how often each weekday occurred. Raw
     * sums would favour whichever weekday happens to fall five times into 30 days.
     */
    private List<TeamStats.Rhythm> buildRhythms(LocalDateTime since, LocalDateTime now, LocalDateTime w30d) {
        LocalDateTime from = since == null || since.isBefore(w30d) ? w30d : since;
        List<String> types = RHYTHM_LINES.keySet().stream().map(Enum::name).toList();

        // Hour of day: slot 0..23, each covered once per day
        long days = Math.max(1, ChronoUnit.DAYS.between(from.toLocalDate(), now.toLocalDate()) + 1);
        List<String> hourLabels = new ArrayList<>();
        List<String> hourAxis = new ArrayList<>();
        double[] perHour = new double[24];
        for (int h = 0; h < 24; h++) {
            hourLabels.add(String.format(Locale.ROOT, "%02d:00", h));
            hourAxis.add(h % 6 == 0 ? String.format(Locale.ROOT, "%02d", h) : "");
            perHour[h] = days;
        }
        TeamStats.Rhythm byHour = buildRhythm("By hour of day", "average per day, server time",
                hourLabels, hourAxis, analyticsRepository.countBySlot("hour", from, types), 0, perHour);

        // Weekday: ISO numbering, Monday = 1
        double[] perWeekday = new double[7];
        for (LocalDate d = from.toLocalDate(); !d.isAfter(now.toLocalDate()); d = d.plusDays(1)) {
            perWeekday[d.getDayOfWeek().getValue() - 1]++;
        }
        List<String> weekdayAxis = WEEKDAYS.stream().map(day -> day.substring(0, 3)).toList();
        TeamStats.Rhythm byWeekday = buildRhythm("By weekday", "average per day of that weekday",
                WEEKDAYS, weekdayAxis, analyticsRepository.countBySlot("isodow", from, types), 1, perWeekday);

        return List.of(byHour, byWeekday);
    }

    private TeamStats.Rhythm buildRhythm(String title, String hint, List<String> labels, List<String> axis,
                                         List<AnalyticsEventRepository.SlotCount> rows, int firstSlot,
                                         double[] occurrences) {
        int slots = labels.size();
        Map<AnalyticsEventType, double[]> sums = new EnumMap<>(AnalyticsEventType.class);
        RHYTHM_LINES.keySet().forEach(type -> sums.put(type, new double[slots]));
        for (var row : rows) {
            AnalyticsEventType type = parseType(row.getEventType());
            int index = row.getSlot() == null ? -1 : row.getSlot() - firstSlot;
            if (type == null || !sums.containsKey(type) || index < 0 || index >= slots) {
                continue;
            }
            sums.get(type)[index] += row.getCount();
        }

        List<TeamStats.RhythmLine> lines = new ArrayList<>();
        RHYTHM_LINES.forEach((type, color) -> {
            double[] sum = sums.get(type);
            List<Double> averages = new ArrayList<>(slots);
            double max = 0;
            int peak = -1;
            for (int i = 0; i < slots; i++) {
                double avg = occurrences[i] > 0 ? sum[i] / occurrences[i] : 0;
                averages.add(avg);
                if (avg > max) {
                    max = avg;
                    peak = i;
                }
            }
            String label = type == PAGE_VIEW ? "Page views" : prettify(type.name()) + "s";
            lines.add(new TeamStats.RhythmLine(label, color, averages, max, peak < 0 ? null : labels.get(peak)));
        });
        return new TeamStats.Rhythm(title, hint, labels, axis, lines);
    }

    // ------------------------------------------------------------------
    // Blog
    // ------------------------------------------------------------------

    /** Published posts first, the most read of the last 30 days on top. */
    private static final Comparator<TeamStats.PostViews> BLOG_ORDER = Comparator
            .comparing((TeamStats.PostViews p) -> !p.isPublished())
            .thenComparing(Comparator.comparingLong((TeamStats.PostViews p) -> p.views().d30()).reversed())
            .thenComparing(Comparator.comparingLong(TeamStats.PostViews::total).reversed())
            .thenComparing(TeamStats.PostViews::date, Comparator.nullsLast(Comparator.reverseOrder()));

    /**
     * Joins the counted views with the posts on disk. Every published post gets a row, so
     * a post nobody has opened shows as zero instead of being missing. Counts whose key
     * matches no post any more (the post was renamed or deleted) are kept as their own
     * rows: the views happened, and dropping them would make the sum disagree with the
     * event log.
     */
    private TeamStats.Blog buildBlog(LocalDateTime w1h, LocalDateTime w8h, LocalDateTime w2d,
                                     LocalDateTime w7d, LocalDateTime w30d) {
        Map<String, DimensionWindows> byKey = new HashMap<>();
        for (DimensionWindows row : analyticsRepository.windowsByDimension(
                BLOG_POST_VIEW.name(), w1h, w8h, w2d, w7d, w30d)) {
            byKey.put(row.getLabel(), row);
        }

        List<TeamStats.PostViews> posts = new ArrayList<>();
        for (BlogPost post : blogService.all()) {
            DimensionWindows row = byKey.remove(Dimensions.blogPost(post.slug()));
            if (post.draft() && row == null) {
                continue; // a draft no visitor could open has nothing to report
            }
            posts.add(postViews(post.slug(), post.title(), post.draft() ? "draft" : "published", post.date(), row));
        }
        for (DimensionWindows row : byKey.values()) {
            posts.add(postViews(null, row.getLabel(), "removed", null, row));
        }
        posts.sort(BLOG_ORDER);

        TeamStats.Window sum = posts.stream().map(TeamStats.PostViews::views)
                .reduce(TeamStats.Window.ZERO, (a, b) -> new TeamStats.Window(
                        a.h1() + b.h1(), a.h8() + b.h8(), a.d2() + b.d2(), a.d7() + b.d7(), a.d30() + b.d30()));
        long total = posts.stream().mapToLong(TeamStats.PostViews::total).sum();
        return new TeamStats.Blog(posts, sum, total);
    }

    private TeamStats.PostViews postViews(String slug, String title, String status, LocalDate date,
                                          DimensionWindows row) {
        if (row == null) {
            return new TeamStats.PostViews(slug, title, status, date, TeamStats.Window.ZERO, 0, null);
        }
        return new TeamStats.PostViews(slug, title, status, date,
                new TeamStats.Window(row.getCount1h(), row.getCount8h(), row.getCount2d(),
                        row.getCount7d(), row.getCount30d()),
                row.getTotal(), row.getLastAt());
    }

    // ------------------------------------------------------------------
    // Privacy tools
    // ------------------------------------------------------------------

    /**
     * Every tool gets a row, opened or not. Counted addresses that belong to no tool are
     * mistyped links and left out.
     */
    private List<TeamStats.ToolViews> buildTools(LocalDateTime w1h, LocalDateTime w8h, LocalDateTime w2d,
                                                 LocalDateTime w7d, LocalDateTime w30d) {
        Map<String, ToolWindows> byRoute = new HashMap<>();
        for (ToolWindows row : analyticsRepository.toolPageViews(w1h, w8h, w2d, w7d, w30d)) {
            byRoute.put(row.getLabel(), row);
        }

        List<TeamStats.ToolViews> tools = new ArrayList<>();
        ToolController.GROUPS.stream().flatMap(group -> group.tools().stream()).forEach(tool -> tools.add(
                toolViews("/tools/" + tool.slug(), tool.name(),
                        !tool.slug().equals(ToolController.DNS_LEAK) || dnsLeakService.isEnabled(), byRoute)));
        tools.sort(Comparator.comparingLong((TeamStats.ToolViews t) -> t.views().d30()).reversed());
        tools.addFirst(toolViews("/tools", "Overview of all tools", true, byRoute));
        return tools;
    }

    private TeamStats.ToolViews toolViews(String path, String name, boolean enabled,
                                          Map<String, ToolWindows> byRoute) {
        ToolWindows row = byRoute.get(Dimensions.routeOf(path));
        if (row == null) {
            return new TeamStats.ToolViews(path, name, enabled, TeamStats.Window.ZERO, null);
        }
        return new TeamStats.ToolViews(path, name, enabled,
                new TeamStats.Window(row.getCount1h(), row.getCount8h(), row.getCount2d(),
                        row.getCount7d(), row.getCount30d()),
                row.getLastAt());
    }

    // ------------------------------------------------------------------
    // Windowed rows
    // ------------------------------------------------------------------

    /** Counts and byte sums for one event type, keyed for lookup while building rows. */
    private record Windows(TeamStats.Window count, TeamStats.Window bytes, long previous7d) {
        static final Windows ZERO = new Windows(TeamStats.Window.ZERO, TeamStats.Window.ZERO, 0);
    }

    private Map<AnalyticsEventType, Windows> loadWindows(LocalDateTime w1h, LocalDateTime w8h,
                                                         LocalDateTime w2d, LocalDateTime w7d,
                                                         LocalDateTime w14d, LocalDateTime w30d) {
        Map<AnalyticsEventType, Windows> result = new EnumMap<>(AnalyticsEventType.class);
        for (WindowedCount row : analyticsRepository.aggregateWindows(w1h, w8h, w2d, w7d, w14d, w30d)) {
            AnalyticsEventType type = parseType(row.getEventType());
            if (type == null) {
                continue; // row written by a different build of the enum; ignore rather than fail
            }
            result.put(type, new Windows(
                    new TeamStats.Window(row.getCount1h(), row.getCount8h(), row.getCount2d(),
                            row.getCount7d(), row.getCount30d()),
                    new TeamStats.Window(row.getBytes1h(), row.getBytes8h(), row.getBytes2d(),
                            row.getBytes7d(), row.getBytes30d()),
                    row.getCountPrev7d()));
        }
        return result;
    }

    private AnalyticsEventType parseType(String name) {
        try {
            return AnalyticsEventType.valueOf(name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private List<TeamStats.Section> buildSections(Map<AnalyticsEventType, Windows> w, boolean comparable) {
        List<TeamStats.Section> sections = new ArrayList<>();
        RowFactory row = (type, label, hint, showBytes) -> row(w, type, label, hint, showBytes, comparable);

        sections.add(new TeamStats.Section("Files", "fa-file-arrow-up", List.of(
                row.of(FILE_UPLOAD, "Uploads", "New files accepted and stored", true),
                row.of(FILE_DOWNLOAD, "Downloads", "File content actually served", true),
                row.of(FILE_VIEW, "Views", "Download pages opened", false),
                row.of(FILE_DELETE, "Deletions", "Removed on purpose, by owner or admin", true),
                row.of(FILE_EXPIRE, "Expirations", "Removed by TTL, download limit or burn", true)
        )));

        sections.add(new TeamStats.Section("Paste", "fa-code", List.of(
                row.of(SNIPPET_CREATE, "Created", "New snippets", true),
                row.of(SNIPPET_VIEW, "Views", "Snippet content retrieved", true),
                row.of(SNIPPET_DELETE, "Deletions", "Removed on purpose", false),
                row.of(SNIPPET_EXPIRE, "Expirations", "Removed by TTL, view limit or burn", false)
        )));

        sections.add(new TeamStats.Section("Direct transfer", "fa-tower-broadcast", List.of(
                row.of(TRANSFER_ROOM_CREATED, "Rooms opened", "A sender started a transfer", false),
                row.of(TRANSFER_PEER_JOINED, "Peers joined", "A receiver connected to a room", false),
                row.of(TRANSFER_COMPLETED, "Paired", "Rooms that ended with both peers connected", false),
                row.of(TRANSFER_ABANDONED, "Abandoned", "Rooms that ended with no receiver", false)
        )));

        sections.add(new TeamStats.Section("Site", "fa-chart-line", List.of(
                row.of(PAGE_VIEW, "Page views", "HTML pages served", false),
                row.of(BLOG_POST_VIEW, "Blog reads", "Blog posts opened by visitors (no crawlers, no team)", false),
                row.of(LOGIN, "Logins", "Discord sign-ins completed", false)
        )));

        sections.add(new TeamStats.Section("Security", "fa-shield-halved", List.of(
                row.of(VIRUS_BLOCKED, "Virus blocked", "Uploads quarantined by the scanner", false),
                row.of(UPLOAD_REJECTED, "Uploads rejected", "Refused by blocklist or file policy", false),
                row.of(RATE_LIMITED, "Rate limited", "Requests throttled", false)
        )));

        return sections;
    }

    @FunctionalInterface
    private interface RowFactory {
        TeamStats.Row of(AnalyticsEventType type, String label, String hint, boolean showBytes);
    }

    private TeamStats.Row row(Map<AnalyticsEventType, Windows> w, AnalyticsEventType type,
                              String label, String hint, boolean showBytes, boolean comparable) {
        Windows windows = w.getOrDefault(type, Windows.ZERO);
        return new TeamStats.Row(label, hint, windows.count(), showBytes ? windows.bytes() : null,
                comparable ? windows.previous7d() : null);
    }

    // ------------------------------------------------------------------
    // Live figures
    // ------------------------------------------------------------------

    private TeamStats.Live buildLive(UploadedFileRepository.FileSnapshot f,
                                     SnippetRepository.SnippetSnapshot s,
                                     LocalDateTime since30d) {
        long quota = storageConfig.getMaxTotalStorageBytes();
        double usedPercent = quota > 0 ? (f.getTotalBytes() * 100.0 / quota) : 0.0;

        return new TeamStats.Live(
                f.getTotalFiles(), f.getTotalBytes(), f.getActiveFiles(), f.getExpiredPending(),
                f.getEncryptedFiles(), f.getBurnFiles(), f.getPasswordFiles(), f.getLimitedFiles(),
                f.getOwnedFiles(), f.getExecutableFiles(), f.getFlaggedFiles(),
                f.getLifetimeDownloads(), f.getLifetimeViews(), f.getLargestFile(),
                f.getExpiringNextHour(), f.getExpiringNextDay(),

                s.getTotalSnippets(), s.getTotalChars(), s.getTotalLines(), s.getActiveSnippets(),
                s.getExpiredPending(), s.getEncryptedSnippets(), s.getBurnSnippets(),
                s.getPasswordSnippets(), s.getOwnedSnippets(),
                s.getLifetimeDownloads(), s.getLifetimeViews(),
                s.getLargestSnippet(), s.getExpiringNextDay(),

                transferSignalingHandler.activeRoomCount(),
                transferSignalingHandler.pairedRoomCount(),

                discordUserRepository.count(),
                discordUserRepository.countActiveSince(since30d),
                discordUserRepository.countRegisteredSince(since30d),

                quota, usedPercent
        );
    }

    // ------------------------------------------------------------------
    // Breakdowns
    // ------------------------------------------------------------------

    private static final String TRAFFIC = TeamStats.BREAKDOWN_GROUPS.get(0);
    private static final String STORED = TeamStats.BREAKDOWN_GROUPS.get(1);
    private static final String SECURITY = TeamStats.BREAKDOWN_GROUPS.get(2);

    private static final List<String> SIZE_BUCKETS =
            List.of("Under 1 MB", "1 – 10 MB", "10 – 100 MB", "100 MB – 1 GB", "1 GB and more");

    /** The lifetimes the upload form offers (SecureTokenUtil), in hours. */
    private static final Map<Integer, String> LIFETIMES = new LinkedHashMap<>();

    static {
        LIFETIMES.put(1, "1 hour");
        LIFETIMES.put(6, "6 hours");
        LIFETIMES.put(12, "12 hours");
        LIFETIMES.put(24, "1 day");
        LIFETIMES.put(72, "3 days");
        LIFETIMES.put(168, "7 days");
        LIFETIMES.put(336, "14 days");
        LIFETIMES.put(720, "30 days");
    }

    /** Reasons recorded with FILE_EXPIRE and FILE_DELETE, in words. */
    private static final Map<String, String> REMOVAL_LABELS = Map.of(
            "ttl", "Lifetime ran out",
            "download-limit", "Download limit reached",
            "burn", "Burnt after reading",
            "owner-token", "Deleted by the uploader",
            "admin", "Deleted by an admin");

    /** Reasons recorded with UPLOAD_REJECTED, in words. */
    private static final Map<String, String> REFUSAL_LABELS = Map.of(
            "blocklist", "On the hash blocklist",
            "pattern", "Upload pattern",
            "file-policy", "File policy", // no longer recorded, still in older events
            "invalid-e2e", "Broken encrypted upload");

    private static final Map<String, String> LOGIN_LABELS = Map.of(
            "new", "First sign-in",
            "returning", "Returning");

    /** One bar before it is turned into a percentage. */
    private record Item(String label, long count, long bytes) {}

    private List<TeamStats.Breakdown> buildBreakdowns(LocalDateTime now, LocalDateTime w7d, LocalDateTime w30d,
                                                      List<DimensionCount> logins) {
        List<TeamStats.Breakdown> list = new ArrayList<>();

        // What happened, from the event log
        list.add(fromDimensions("Busiest pages", "fa-signs-post", "views", "7d", TRAFFIC, PAGE_VIEW, w7d));
        list.add(fromDimensions("Uploaded file types", "fa-file-lines", "uploads", "7d", TRAFFIC, FILE_UPLOAD, w7d));
        list.add(fromDimensions("Downloaded file types", "fa-file-arrow-down", "downloads", "7d", TRAFFIC,
                FILE_DOWNLOAD, w7d));
        list.add(breakdown("Upload sizes", "fa-weight-hanging", "uploads", "30d", TRAFFIC, uploadSizes(w30d), false));
        list.add(fromDimensions("New paste languages", "fa-code", "snippets", "7d", TRAFFIC, SNIPPET_CREATE, w7d));
        list.add(fromDimensions("Pastes read by language", "fa-book-open", "reads", "7d", TRAFFIC, SNIPPET_VIEW, w7d));

        // What is here now, from the content tables, and how it leaves
        list.add(fromLabelCounts("Stored content types", "fa-database", "files", "now", STORED,
                fileRepository.topContentTypes(TOP_N)));
        list.add(fromLabelCounts("Stored paste languages", "fa-file-code", "snippets", "now", STORED,
                snippetRepository.topLanguages(TOP_N)));
        list.add(breakdown("Chosen file lifetimes", "fa-hourglass-half", "files", "now", STORED,
                fileLifetimes(now), false));
        list.add(breakdown("Why files were removed", "fa-trash-can", "files", "30d", STORED, removals(w30d), true));

        list.add(breakdown("Logins", "fa-right-to-bracket", "logins", "30d", SECURITY,
                relabel(logins, LOGIN_LABELS, ""), true));
        list.add(breakdown("Refused uploads", "fa-ban", "uploads", "30d", SECURITY, refusals(w30d), true));
        list.add(fromDimensions("Rate limits hit", "fa-gauge-high", "requests", "30d", SECURITY, RATE_LIMITED, w30d));
        list.add(fromLabelCounts("Virus scan results", "fa-shield-virus", "files", "now", SECURITY,
                fileRepository.countByScanStatus()));

        return list;
    }

    /** Upload sizes in fixed buckets, smallest first. Empty when nothing was uploaded. */
    private List<Item> uploadSizes(LocalDateTime since) {
        long[] counts = new long[SIZE_BUCKETS.size()];
        long[] bytes = new long[SIZE_BUCKETS.size()];
        for (var row : analyticsRepository.sizeDistribution(FILE_UPLOAD.name(), since)) {
            int index = row.getSlot() == null ? -1 : row.getSlot() - 1;
            if (index >= 0 && index < counts.length) {
                counts[index] += row.getCount();
                bytes[index] += row.getBytes();
            }
        }
        if (Arrays.stream(counts).sum() == 0) {
            return List.of();
        }
        List<Item> items = new ArrayList<>();
        for (int i = 0; i < counts.length; i++) {
            items.add(new Item(SIZE_BUCKETS.get(i), counts[i], bytes[i]));
        }
        return items;
    }

    /**
     * Every lifetime the form offers, shortest first, including ones nobody picked: an
     * option that is never chosen is a finding too. Anything that matches no option
     * (extended by hand, or created by an older version) is collected under "Other".
     */
    private List<Item> fileLifetimes(LocalDateTime now) {
        Map<String, long[]> byLabel = new LinkedHashMap<>();
        LIFETIMES.values().forEach(label -> byLabel.put(label, new long[2]));
        long[] other = new long[2];
        long total = 0;
        for (var row : fileRepository.lifetimesOfActiveFiles(now)) {
            String label = row.getHours() == null ? null : LIFETIMES.get(row.getHours());
            long[] target = label == null ? other : byLabel.get(label);
            target[0] += row.getCount();
            target[1] += row.getBytes();
            total += row.getCount();
        }
        if (total == 0) {
            return List.of();
        }
        List<Item> items = new ArrayList<>();
        byLabel.forEach((label, v) -> items.add(new Item(label, v[0], v[1])));
        if (other[0] > 0) {
            items.add(new Item("Other", other[0], other[1]));
        }
        return items;
    }

    /** Expiries and deletions together: the whole answer to "where did the files go". */
    private List<Item> removals(LocalDateTime since) {
        List<Item> items = new ArrayList<>();
        items.addAll(relabel(analyticsRepository.topDimensions(FILE_EXPIRE.name(), since, TOP_N), REMOVAL_LABELS, ""));
        items.addAll(relabel(analyticsRepository.topDimensions(FILE_DELETE.name(), since, TOP_N), REMOVAL_LABELS, ""));
        return items;
    }

    /** Policy rejections and virus findings together, each virus under its own name. */
    private List<Item> refusals(LocalDateTime since) {
        List<Item> items = new ArrayList<>();
        items.addAll(relabel(analyticsRepository.topDimensions(UPLOAD_REJECTED.name(), since, TOP_N),
                REFUSAL_LABELS, ""));
        items.addAll(relabel(analyticsRepository.topDimensions(VIRUS_BLOCKED.name(), since, TOP_N),
                Map.of(), "Virus: "));
        return items;
    }

    /** Replaces recorded codes with readable labels; unknown codes keep their name behind {@code prefix}. */
    private List<Item> relabel(List<DimensionCount> rows, Map<String, String> labels, String prefix) {
        return rows.stream()
                .map(r -> new Item(labels.getOrDefault(r.getLabel(), prefix + r.getLabel()), r.getCount(), r.getBytes()))
                .toList();
    }

    /**
     * Turns items into bars. Items with the same label are merged first, which is what lets
     * two event types share one breakdown.
     *
     * @param byCount most common first; false keeps the given order, for scales like sizes
     */
    private TeamStats.Breakdown breakdown(String title, String icon, String unit, String period, String group,
                                          List<Item> items, boolean byCount) {
        Map<String, long[]> merged = new LinkedHashMap<>();
        for (Item item : items) {
            long[] sum = merged.computeIfAbsent(item.label(), k -> new long[2]);
            sum[0] += item.count();
            sum[1] += item.bytes();
        }
        long total = merged.values().stream().mapToLong(v -> v[0]).sum();
        List<TeamStats.Breakdown.Entry> entries = new ArrayList<>();
        merged.forEach((label, v) -> entries.add(
                new TeamStats.Breakdown.Entry(label, v[0], v[1], percent(v[0], total))));
        if (byCount) {
            entries.sort(Comparator.comparingLong(TeamStats.Breakdown.Entry::count).reversed());
        }
        return new TeamStats.Breakdown(title, icon, unit, period, group, entries);
    }

    private TeamStats.Breakdown fromDimensions(String title, String icon, String unit, String period, String group,
                                               AnalyticsEventType type, LocalDateTime since) {
        var rows = analyticsRepository.topDimensions(type.name(), since, TOP_N);
        List<Item> items = rows.stream().map(r -> new Item(r.getLabel(), r.getCount(), r.getBytes())).toList();
        return breakdown(title, icon, unit, period, group, items, true);
    }

    private TeamStats.Breakdown fromLabelCounts(String title, String icon, String unit, String period, String group,
                                                List<UploadedFileRepository.LabelCount> rows) {
        List<Item> items = rows.stream()
                .map(r -> new Item(r.getLabel() == null ? "unknown" : r.getLabel(), r.getCount(), 0L))
                .toList();
        return breakdown(title, icon, unit, period, group, items, true);
    }

    private double percent(long value, long total) {
        return total > 0 ? (value * 100.0 / total) : 0.0;
    }

    // ------------------------------------------------------------------
    // Time series
    // ------------------------------------------------------------------

    /**
     * Builds one chart series by bucketing events in the database.
     *
     * <p>Buckets with no events produce no row, so the result is densified against a
     * generated axis. Without that, a quiet hour would shift every later point one slot
     * to the left and silently distort the whole chart.
     */
    private TeamStats.Series buildSeries(String title, String unit, LocalDateTime since,
                                         DateTimeFormatter labelFormat) {
        List<String> typeNames = CHART_LINES.keySet().stream().map(Enum::name).toList();
        var rows = analyticsRepository.countByBucket(unit, since, typeNames);

        boolean hourly = "hour".equals(unit);

        // Axis: every bucket between `since` and now, whether or not it saw events.
        List<LocalDateTime> axis = new ArrayList<>();
        LocalDateTime cursor = truncate(since, hourly);
        LocalDateTime end = truncate(LocalDateTime.now(), hourly);
        while (!cursor.isAfter(end)) {
            axis.add(cursor);
            cursor = hourly ? cursor.plusHours(1) : cursor.plusDays(1);
        }

        Map<LocalDateTime, Integer> slotOf = new LinkedHashMap<>();
        for (int i = 0; i < axis.size(); i++) {
            slotOf.put(axis.get(i), i);
        }

        Map<AnalyticsEventType, long[]> values = new EnumMap<>(AnalyticsEventType.class);
        for (AnalyticsEventType type : CHART_LINES.keySet()) {
            values.put(type, new long[axis.size()]);
        }

        long max = 0;
        for (var bucketRow : rows) {
            AnalyticsEventType type = parseType(bucketRow.getEventType());
            if (type == null || bucketRow.getBucket() == null) {
                continue;
            }
            Integer slot = slotOf.get(truncate(bucketRow.getBucket(), hourly));
            long[] line = values.get(type);
            if (slot == null || line == null) {
                continue; // bucket outside the generated axis; drop rather than misplace it
            }
            line[slot] = bucketRow.getCount();
            max = Math.max(max, bucketRow.getCount());
        }

        List<TeamStats.Series.Line> lines = new ArrayList<>();
        CHART_LINES.forEach((type, color) -> {
            long[] raw = values.get(type);
            List<Long> boxed = new ArrayList<>(raw.length);
            for (long v : raw) {
                boxed.add(v);
            }
            lines.add(new TeamStats.Series.Line(prettify(type.name()), color, boxed));
        });

        List<String> labels = axis.stream().map(labelFormat::format).toList();
        return new TeamStats.Series(title, labels, lines, max);
    }

    private LocalDateTime truncate(LocalDateTime value, boolean hourly) {
        return hourly
                ? value.withMinute(0).withSecond(0).withNano(0)
                : value.toLocalDate().atStartOfDay();
    }

    /** FILE_UPLOAD becomes "File upload", for chart legends. */
    private String prettify(String enumName) {
        String lower = enumName.toLowerCase(Locale.ROOT).replace('_', ' ');
        return Character.toUpperCase(lower.charAt(0)) + lower.substring(1);
    }
}
