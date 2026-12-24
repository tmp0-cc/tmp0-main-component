package cc.tmp0.repository;

import cc.tmp0.entity.AnalyticsEvent;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface AnalyticsEventRepository extends JpaRepository<AnalyticsEvent, Long> {

    /**
     * One row per event type, with the count and byte sum for all five windows at once.
     *
     * <p>Deliberately a single scan rather than five separate window queries: the table
     * is append-only and grows with every page view, so it is the widest window (30d)
     * that costs, and running it once with conditional aggregation costs the same as
     * running the 30d query alone. Rows older than the widest window are filtered out
     * up front so the index range stays bounded.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT e.eventType AS eventType,
                   SUM(CASE WHEN e.occurredAt >= :w1h  THEN 1L ELSE 0L END) AS count1h,
                   SUM(CASE WHEN e.occurredAt >= :w8h  THEN 1L ELSE 0L END) AS count8h,
                   SUM(CASE WHEN e.occurredAt >= :w2d  THEN 1L ELSE 0L END) AS count2d,
                   SUM(CASE WHEN e.occurredAt >= :w7d  THEN 1L ELSE 0L END) AS count7d,
                   COUNT(e)                                                 AS count30d,
                   SUM(CASE WHEN e.occurredAt >= :w14d AND e.occurredAt < :w7d THEN 1L ELSE 0L END) AS countPrev7d,
                   COALESCE(SUM(CASE WHEN e.occurredAt >= :w1h  THEN e.sizeBytes ELSE 0L END), 0L) AS bytes1h,
                   COALESCE(SUM(CASE WHEN e.occurredAt >= :w8h  THEN e.sizeBytes ELSE 0L END), 0L) AS bytes8h,
                   COALESCE(SUM(CASE WHEN e.occurredAt >= :w2d  THEN e.sizeBytes ELSE 0L END), 0L) AS bytes2d,
                   COALESCE(SUM(CASE WHEN e.occurredAt >= :w7d  THEN e.sizeBytes ELSE 0L END), 0L) AS bytes7d,
                   COALESCE(SUM(e.sizeBytes), 0L)                           AS bytes30d
            FROM AnalyticsEvent e
            WHERE e.occurredAt >= :w30d
            GROUP BY e.eventType
            """)
    List<WindowedCount> aggregateWindows(@Param("w1h") LocalDateTime w1h,
                                         @Param("w8h") LocalDateTime w8h,
                                         @Param("w2d") LocalDateTime w2d,
                                         @Param("w7d") LocalDateTime w7d,
                                         @Param("w14d") LocalDateTime w14d,
                                         @Param("w30d") LocalDateTime w30d);

    /** Projection for {@link #aggregateWindows}. Order matches the windows on the stats page. */
    interface WindowedCount {
        String getEventType();
        long getCount1h();
        long getCount8h();
        long getCount2d();
        long getCount7d();
        long getCount30d();
        /** The 7 days before the last 7, for the week-over-week trend. */
        long getCountPrev7d();
        long getBytes1h();
        long getBytes8h();
        long getBytes2d();
        long getBytes7d();
        long getBytes30d();
    }

    /**
     * Top dimension values for one event type within a window — drives the
     * "top file types", "top languages" and "busiest pages" breakdowns.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT e.dimension AS label, COUNT(e) AS count, COALESCE(SUM(e.sizeBytes), 0L) AS bytes
            FROM AnalyticsEvent e
            WHERE e.eventType = :eventType AND e.occurredAt >= :since AND e.dimension IS NOT NULL
            GROUP BY e.dimension
            ORDER BY COUNT(e) DESC
            LIMIT :limit
            """)
    List<DimensionCount> topDimensions(@Param("eventType") String eventType,
                                       @Param("since") LocalDateTime since,
                                       @Param("limit") int limit);

    interface DimensionCount {
        String getLabel();
        long getCount();
        long getBytes();
    }

    /**
     * Counts per dimension value for one event type, over the five windows and over
     * everything still retained — drives the per-post table of blog views.
     *
     * <p>Unlike {@link #aggregateWindows} this has no lower bound on time, because "how
     * often was this post read" is a question about its whole life, not the last month.
     * The (eventType, occurredAt) index keeps the scan to this one type's rows.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT e.dimension AS label,
                   SUM(CASE WHEN e.occurredAt >= :w1h  THEN 1L ELSE 0L END) AS count1h,
                   SUM(CASE WHEN e.occurredAt >= :w8h  THEN 1L ELSE 0L END) AS count8h,
                   SUM(CASE WHEN e.occurredAt >= :w2d  THEN 1L ELSE 0L END) AS count2d,
                   SUM(CASE WHEN e.occurredAt >= :w7d  THEN 1L ELSE 0L END) AS count7d,
                   SUM(CASE WHEN e.occurredAt >= :w30d THEN 1L ELSE 0L END) AS count30d,
                   COUNT(e)                                                 AS total,
                   MAX(e.occurredAt)                                        AS lastAt
            FROM AnalyticsEvent e
            WHERE e.eventType = :eventType AND e.dimension IS NOT NULL
            GROUP BY e.dimension
            """)
    List<DimensionWindows> windowsByDimension(@Param("eventType") String eventType,
                                              @Param("w1h") LocalDateTime w1h,
                                              @Param("w8h") LocalDateTime w8h,
                                              @Param("w2d") LocalDateTime w2d,
                                              @Param("w7d") LocalDateTime w7d,
                                              @Param("w30d") LocalDateTime w30d);

    /** Projection for {@link #windowsByDimension}. */
    interface DimensionWindows {
        String getLabel();
        long getCount1h();
        long getCount8h();
        long getCount2d();
        long getCount7d();
        long getCount30d();
        long getTotal();
        LocalDateTime getLastAt();
    }

    /**
     * Page views of the tools overview and of every address below it. Bounded to 30 days,
     * unlike {@link #windowsByDimension}: page views are by far the most common event.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT e.dimension AS label,
                   SUM(CASE WHEN e.occurredAt >= :w1h  THEN 1L ELSE 0L END) AS count1h,
                   SUM(CASE WHEN e.occurredAt >= :w8h  THEN 1L ELSE 0L END) AS count8h,
                   SUM(CASE WHEN e.occurredAt >= :w2d  THEN 1L ELSE 0L END) AS count2d,
                   SUM(CASE WHEN e.occurredAt >= :w7d  THEN 1L ELSE 0L END) AS count7d,
                   COUNT(e)                                                 AS count30d,
                   MAX(e.occurredAt)                                        AS lastAt
            FROM AnalyticsEvent e
            WHERE e.eventType = 'PAGE_VIEW' AND e.occurredAt >= :w30d
              AND (e.dimension = '/tools' OR e.dimension LIKE '/tools/%')
            GROUP BY e.dimension
            """)
    List<ToolWindows> toolPageViews(@Param("w1h") LocalDateTime w1h,
                                    @Param("w8h") LocalDateTime w8h,
                                    @Param("w2d") LocalDateTime w2d,
                                    @Param("w7d") LocalDateTime w7d,
                                    @Param("w30d") LocalDateTime w30d);

    /** Projection for {@link #toolPageViews}. */
    interface ToolWindows {
        String getLabel();
        long getCount1h();
        long getCount8h();
        long getCount2d();
        long getCount7d();
        long getCount30d();
        LocalDateTime getLastAt();
    }

    /**
     * Event counts bucketed over time, for the activity chart.
     *
     * <p>Native because {@code date_trunc} has no JPQL equivalent. The unit is a bound
     * parameter with an explicit cast: without the cast PostgreSQL cannot infer the type
     * of a bare placeholder in that position and fails the statement outright. The value
     * is never user input — {@link cc.tmp0.service.TeamStatsService} passes one of two
     * literals chosen by the requested range.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query(value = """
            SELECT date_trunc(CAST(:unit AS text), occurred_at) AS bucket,
                   event_type AS eventType,
                   COUNT(*) AS count
            FROM analytics_events
            WHERE occurred_at >= :since AND event_type IN (:eventTypes)
            GROUP BY bucket, event_type
            ORDER BY bucket ASC
            """, nativeQuery = true)
    List<TimeBucket> countByBucket(@Param("unit") String unit,
                                   @Param("since") LocalDateTime since,
                                   @Param("eventTypes") List<String> eventTypes);

    interface TimeBucket {
        /** date_trunc returns a timestamp; the driver maps it to LocalDateTime, and
         *  declaring java.sql.Timestamp here makes the projection fail at runtime. */
        LocalDateTime getBucket();
        String getEventType();
        long getCount();
    }

    /**
     * Event counts folded onto a recurring slot — hour of day or day of week — for the
     * "when are people here" charts.
     *
     * <p>Native for the same reason as {@link #countByBucket}. {@code field} is passed to
     * {@code date_part} and is always one of two literals from
     * {@link cc.tmp0.service.TeamStatsService}, never user input. Times are server-local,
     * like everything else in this table.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query(value = """
            SELECT CAST(date_part(CAST(:field AS text), occurred_at) AS integer) AS slot,
                   event_type AS eventType,
                   COUNT(*) AS count
            FROM analytics_events
            WHERE occurred_at >= :since AND event_type IN (:eventTypes)
            GROUP BY slot, event_type
            """, nativeQuery = true)
    List<SlotCount> countBySlot(@Param("field") String field,
                                @Param("since") LocalDateTime since,
                                @Param("eventTypes") List<String> eventTypes);

    interface SlotCount {
        Integer getSlot();
        String getEventType();
        long getCount();
    }

    /**
     * Sizes of one event type sorted into fixed buckets (under 1 MB, under 10 MB, ...),
     * so the page can show what a typical upload looks like rather than only the mean,
     * which a handful of multi-gigabyte files would drag far from typical.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query(value = """
            SELECT CASE WHEN size_bytes < 1048576    THEN 1
                        WHEN size_bytes < 10485760   THEN 2
                        WHEN size_bytes < 104857600  THEN 3
                        WHEN size_bytes < 1073741824 THEN 4
                        ELSE 5 END AS slot,
                   COUNT(*) AS count,
                   CAST(COALESCE(SUM(size_bytes), 0) AS bigint) AS bytes
            FROM analytics_events
            WHERE event_type = :eventType AND occurred_at >= :since AND size_bytes IS NOT NULL
            GROUP BY slot
            """, nativeQuery = true)
    List<SizeBucket> sizeDistribution(@Param("eventType") String eventType,
                                      @Param("since") LocalDateTime since);

    interface SizeBucket {
        Integer getSlot();
        long getCount();
        long getBytes();
    }

    /** Oldest retained event — shown on the page so a short history is never mistaken for a quiet period. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT MIN(e.occurredAt) FROM AnalyticsEvent e")
    LocalDateTime findEarliestEvent();

    /** Retention sweep. Returns the number of rows removed. */
    @Modifying
    @Query("DELETE FROM AnalyticsEvent e WHERE e.occurredAt < :cutoff")
    int deleteOlderThan(@Param("cutoff") LocalDateTime cutoff);
}
