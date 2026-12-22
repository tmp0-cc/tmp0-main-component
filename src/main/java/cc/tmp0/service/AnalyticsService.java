package cc.tmp0.service;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.entity.AnalyticsEvent;
import cc.tmp0.repository.AnalyticsEventRepository;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import javax.sql.DataSource;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Records analytics events off the request path.
 *
 * <p>Recording is a side effect of uploads, downloads and page views, so it follows two
 * rules: it never blocks the caller, and it never fails the caller. {@link #record} only
 * appends to an in-memory queue; a scheduler drains that queue into one batch insert.
 * A single upload therefore costs an object allocation rather than a database round trip,
 * and a database that is briefly unavailable costs statistics, not uploads.
 *
 * <p>The queue is bounded. Under a flood the newest events are dropped and counted
 * rather than growing the heap without limit — losing statistics is always preferable
 * to an OutOfMemoryError in the service they describe.
 */
@Service
@Slf4j
public class AnalyticsService {

    private final AnalyticsEventRepository repository;
    private final JdbcTemplate jdbc;

    public AnalyticsService(AnalyticsEventRepository repository, DataSource dataSource) {
        this.repository = repository;
        this.jdbc = new JdbcTemplate(dataSource);
    }

    @Value("${app.analytics.enabled:true}")
    private boolean enabled;

    /** Hard cap on unflushed events. ~200 bytes/event, so 50k is a few MB worst case. */
    @Value("${app.analytics.queue-capacity:50000}")
    private int queueCapacity;

    /** Rows per insert batch. */
    private static final int FLUSH_BATCH_SIZE = 500;

    /**
     * Written with plain JDBC rather than through the entity. The table's id is an identity
     * column, and Hibernate cannot batch inserts for those (it has to read each generated
     * id back), so saveAll() sent every event as a statement and a round trip of its own,
     * 500 of them for a "batch" of 500. As a JDBC batch the same rows go out together, and
     * with reWriteBatchedInserts on the connection URL the driver folds them into a few
     * multi-row statements.
     */
    private static final String INSERT_SQL =
            "INSERT INTO analytics_events (event_type, occurred_at, size_bytes, dimension) VALUES (?, ?, ?, ?)";

    private final ConcurrentLinkedQueue<AnalyticsEvent> pending = new ConcurrentLinkedQueue<>();
    private final AtomicInteger pendingSize = new AtomicInteger();
    private final AtomicLong dropped = new AtomicLong();

    /**
     * Queue one event. Safe to call from any thread, inside or outside a transaction,
     * and safe to call on a path that must not fail: every error is swallowed.
     *
     * @param sizeBytes bytes involved, or null when the event has no natural size
     * @param dimension coarse grouping label, or null. Truncated and lower-cased so a
     *                  caller cannot blow the column width or fragment the grouping.
     */
    public void record(AnalyticsEventType type, Long sizeBytes, String dimension) {
        if (!enabled || type == null) {
            return;
        }
        try {
            // Check-then-increment races can overshoot the cap slightly under
            // concurrency. That is fine — the cap is a memory guard, not a quota.
            if (pendingSize.get() >= queueCapacity) {
                long total = dropped.incrementAndGet();
                if (total == 1 || total % 10_000 == 0) {
                    log.warn("Analytics queue full ({} events); dropped {} so far. Is the flush failing?",
                            queueCapacity, total);
                }
                return;
            }
            pending.add(AnalyticsEvent.builder()
                    .eventType(type.name())
                    .occurredAt(LocalDateTime.now())
                    .sizeBytes(sizeBytes)
                    .dimension(normalise(dimension))
                    .build());
            pendingSize.incrementAndGet();
        } catch (Exception e) {
            // Never propagate: an upload must not fail because its statistics did.
            log.debug("Failed to queue analytics event {}", type, e);
        }
    }

    /** Convenience overload for events that carry neither size nor dimension. */
    public void record(AnalyticsEventType type) {
        record(type, null, null);
    }

    /** Convenience overload for events that carry only a dimension. */
    public void record(AnalyticsEventType type, String dimension) {
        record(type, null, dimension);
    }

    private String normalise(String dimension) {
        if (dimension == null || dimension.isBlank()) {
            return null;
        }
        String trimmed = dimension.trim().toLowerCase(Locale.ROOT);
        return trimmed.length() > 40 ? trimmed.substring(0, 40) : trimmed;
    }

    /**
     * Drains the queue into the database.
     *
     * <p>REQUIRES_NEW and a caught throwable: this runs on the shared scheduler, and a
     * failure here must neither poison an ambient transaction nor stop the scheduled
     * task from running again. Drained events are lost on failure by design — retrying
     * them would risk a growing backlog of the very rows that could not be written.
     */
    @Scheduled(fixedDelayString = "${app.analytics.flush-interval-ms:5000}")
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void flush() {
        if (pending.isEmpty()) {
            return;
        }
        int drained = 0;
        try {
            List<AnalyticsEvent> batch = new ArrayList<>();
            AnalyticsEvent event;
            while ((event = pending.poll()) != null) {
                pendingSize.decrementAndGet();
                batch.add(event);
            }
            drained = batch.size();
            jdbc.batchUpdate(INSERT_SQL, batch, FLUSH_BATCH_SIZE, (statement, row) -> {
                statement.setString(1, row.getEventType());
                statement.setObject(2, row.getOccurredAt());
                if (row.getSizeBytes() != null) {
                    statement.setLong(3, row.getSizeBytes());
                } else {
                    statement.setNull(3, Types.BIGINT);
                }
                statement.setString(4, row.getDimension());
            });
            if (drained > 0) {
                log.debug("Flushed {} analytics events", drained);
            }
        } catch (Exception e) {
            log.error("Analytics flush failed; {} queued events were lost", drained, e);
        }
    }

    /**
     * Retention sweep. The table is the only unbounded-growth structure this feature
     * adds, and rows older than the widest window (30d) can never appear on the page,
     * so keeping them would cost disk and scan time for nothing. Default keeps 400 days
     * to leave room for year-over-year comparisons.
     */
    @Transactional
    public int purgeOlderThan(int retentionDays) {
        int removed = repository.deleteOlderThan(LocalDateTime.now().minusDays(retentionDays));
        if (removed > 0) {
            log.info("Analytics retention: removed {} events older than {} days", removed, retentionDays);
        }
        return removed;
    }

    /** Best-effort flush on shutdown so a graceful restart does not discard the last seconds. */
    @PreDestroy
    public void flushOnShutdown() {
        try {
            flush();
        } catch (Exception e) {
            log.debug("Final analytics flush failed", e);
        }
    }

    /** Events dropped because the queue was full, for the health line on the stats page. */
    public long droppedCount() {
        return dropped.get();
    }

    public boolean isEnabled() {
        return enabled;
    }
}
