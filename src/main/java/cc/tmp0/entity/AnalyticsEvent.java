package cc.tmp0.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * Append-only analytics event — the time series behind the team statistics page.
 *
 * <p>Why this table has to exist: nothing else in the schema records <em>when</em>
 * something happened. {@code UploadedFile.downloadCount} and {@code viewCount} are
 * counters on the row, so they answer "how often in total" but never "how often in
 * the last 8 hours", and both vanish with the row when a file expires or is deleted.
 * The transparency log covers files only, and by design stores hashes for audit
 * rather than dimensions for aggregation.
 *
 * <p>Privacy: this table follows the same zero-knowledge rule as the rest of the
 * service. No IP addresses, no Discord IDs (not even hashed), no file names, no
 * snippet content — an event says what kind of thing happened, when, how big it
 * was, and one coarse dimension. Rows are therefore not personal data and cannot
 * be correlated back to a user, which is also why they can safely outlive the
 * content they describe.
 *
 * <p>The table is written on hot paths (every upload, download and page view), so
 * it is deliberately narrow: five columns, two indexes, no foreign keys.
 */
@Entity
@Table(name = "analytics_events", indexes = {
    // Every window query filters on occurredAt; the composite index serves the
    // per-type rollups and the plain one the whole-table scans over a window.
    @Index(name = "idx_analytics_occurred", columnList = "occurredAt"),
    @Index(name = "idx_analytics_type_occurred", columnList = "eventType,occurredAt")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AnalyticsEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** {@link cc.tmp0.analytics.AnalyticsEventType} name. Stored as text so an unknown
     *  future type read back from an old row can never break deserialisation. */
    @Column(nullable = false, length = 32)
    private String eventType;

    @Column(nullable = false)
    private LocalDateTime occurredAt;

    /**
     * Bytes involved, where the notion makes sense: file size on upload/download/delete,
     * character count for snippets. Null for events with no natural size (page views,
     * transfer signalling, logins).
     */
    private Long sizeBytes;

    /**
     * One low-cardinality grouping value, meaning depends on the event type:
     * file extension for file events, language for snippet events, route template for
     * page views, reason for deletions. Kept coarse on purpose — it must never be
     * specific enough to identify a single item or person.
     */
    @Column(length = 40)
    private String dimension;
}
