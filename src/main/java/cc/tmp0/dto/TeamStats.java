package cc.tmp0.dto;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

/**
 * Everything the team statistics page renders, assembled once per request.
 *
 * <p>Split by how the numbers are obtained, because the two kinds carry different
 * guarantees and the page labels them differently:
 *
 * <ul>
 *   <li><b>Windowed</b> rows come from the append-only event log. They are complete
 *       only for the period since analytics started recording — see {@code since}.</li>
 *   <li><b>Live</b> figures are counted from the content tables and are always exact,
 *       but describe only the present moment; they have no history.</li>
 * </ul>
 */
public record TeamStats(
        LocalDateTime generatedAt,
        // Oldest retained event; null when nothing has been recorded yet.
        LocalDateTime since,
        boolean analyticsEnabled,
        // Events discarded because the write queue was saturated. Non-zero means figures undercount.
        long droppedEvents,

        List<Section> sections,
        Live live,
        List<Breakdown> breakdowns,
        Series hourly,
        Series daily,
        Blog blog,
        // The tools overview, then every tool, the most opened of the last 30 days on top.
        List<ToolViews> tools,
        // Derived ratios over the last 30 days, for the "Key figures" tiles.
        List<Kpi> kpis,
        // Activity folded onto hour of day and day of week.
        List<Rhythm> rhythms
) {

    /** Breakdown groups, in the order the page shows them. */
    public static final List<String> BREAKDOWN_GROUPS = List.of("Traffic", "Stored content", "Accounts & security");

    /** For the template, which may not reach static fields. */
    public List<String> breakdownGroups() {
        return BREAKDOWN_GROUPS;
    }

    /**
     * One derived figure.
     *
     * @param value null when it cannot be computed yet (nothing to divide by)
     * @param unit  how to format the value: "bytes", "percent", "ratio" or "count"
     * @param hint  the numbers behind it, in words
     */
    public record Kpi(String label, Double value, String unit, String hint) {
        public boolean hasValue() {
            return value != null;
        }
    }

    /**
     * Average activity per recurring slot (hour of day or weekday) over the last 30 days.
     * Every line is scaled to its own peak: the point is the shape of each line, and on a
     * shared scale page views would flatten uploads into nothing.
     *
     * @param labels     full slot names for tooltips ("20:00", "Monday")
     * @param axisLabels what is printed under the chart; blank where it would crowd
     */
    public record Rhythm(String title, String hint, List<String> labels, List<String> axisLabels,
                         List<RhythmLine> lines) {
        public boolean isEmpty() {
            return lines == null || lines.stream().allMatch(line -> line.max() <= 0);
        }
    }

    /** @param peak the busiest slot, or null when the line has no events */
    public record RhythmLine(String label, String color, List<Double> values, double max, String peak) {}

    /**
     * How often each blog post was opened, from the event log. Lists every published post,
     * read or not, then any counted key that no longer matches one (renamed or deleted).
     *
     * @param sum   all posts together, for the footer row
     * @param total all posts together over the whole retained history
     */
    public record Blog(List<PostViews> posts, Window sum, long total) {
        public boolean isEmpty() {
            return posts == null || posts.isEmpty();
        }
    }

    /**
     * One post's views.
     *
     * @param slug   null when the counted key matches no current post
     * @param title  the post title, or the counted key when there is no post
     * @param status "published", "draft" or "removed"
     * @param date   publication date from the post header; null for removed posts
     * @param total  views over everything still retained, not only the last 30 days
     * @param lastViewedAt newest counted view; null when the post was never read
     */
    public record PostViews(String slug, String title, String status, LocalDate date,
                            Window views, long total, LocalDateTime lastViewedAt) {
        public boolean isPublished() {
            return "published".equals(status);
        }
    }

    /**
     * Page views of one privacy tool. Opening the page is all the server sees of most tools.
     *
     * @param enabled      false when this server does not offer the tool
     * @param lastViewedAt newest view of the last 30 days; null when there was none
     */
    public record ToolViews(String path, String name, boolean enabled, Window views, LocalDateTime lastViewedAt) {}

    /** A group of windowed rows, rendered as one table. */
    public record Section(String title, String icon, List<Row> rows) {}

    /**
     * One measured quantity across the five windows.
     *
     * @param bytes      byte totals for the same windows, or null when the quantity has no size
     * @param previous7d count of the 7 days before the last 7; null while the event history
     *                   is shorter than 14 days, so a half-empty week is never read as a drop
     */
    public record Row(String label, String hint, Window count, Window bytes, Long previous7d) {
        public boolean hasBytes() {
            return bytes != null;
        }

        /** Change of the last 7 days against the 7 before, in percent; null when there is nothing to compare with. */
        public Double trend() {
            if (previous7d == null || previous7d == 0) {
                return null;
            }
            return (count.d7() - previous7d) * 100.0 / previous7d;
        }

        /** Activity this week after none the week before: a percentage would be infinite. */
        public boolean startedThisWeek() {
            return previous7d != null && previous7d == 0 && count.d7() > 0;
        }
    }

    /** The five windows the page reports, in display order. */
    public record Window(long h1, long h8, long d2, long d7, long d30) {
        public static final Window ZERO = new Window(0, 0, 0, 0, 0);
    }

    /** Exact present-moment figures, counted from the content tables. */
    public record Live(
            // Files
            long files, long fileBytes, long filesActive, long filesExpiredPending,
            long filesEncrypted, long filesBurn, long filesPassword, long filesLimited,
            long filesOwned, long filesExecutable, long filesFlagged,
            long fileLifetimeDownloads, long fileLifetimeViews, long largestFileBytes,
            long filesExpiringNextHour, long filesExpiringNextDay,
            // Snippets
            long snippets, long snippetChars, long snippetLines, long snippetsActive,
            long snippetsExpiredPending, long snippetsEncrypted, long snippetsBurn,
            long snippetsPassword, long snippetsOwned,
            long snippetLifetimeDownloads, long snippetLifetimeViews,
            long largestSnippetChars, long snippetsExpiringNextDay,
            // Transfer (in-memory, WebRTC signalling)
            long transferRoomsOpen, long transferRoomsPaired,
            // Accounts
            long accounts, long accountsActive30d, long accountsNew30d,
            // Storage quota
            long storageQuotaBytes, double storageUsedPercent
    ) {}

    /**
     * A top-N distribution, rendered as a labelled bar list.
     *
     * @param period which data it covers: "7d", "30d" or "now" for the content tables
     * @param group  one of {@link #BREAKDOWN_GROUPS}
     */
    public record Breakdown(String title, String icon, String unit, String period, String group,
                            List<Entry> entries) {
        public record Entry(String label, long count, long bytes, double percent) {}

        public boolean isEmpty() {
            return entries == null || entries.isEmpty();
        }
    }

    /** A bucketed time series for the activity chart. */
    public record Series(String title, List<String> labels, List<Line> lines, long max) {
        public record Line(String label, String color, List<Long> values) {}

        public boolean isEmpty() {
            return labels == null || labels.isEmpty() || max == 0;
        }
    }
}
