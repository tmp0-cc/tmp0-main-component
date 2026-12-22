package cc.tmp0.config;

import cc.tmp0.security.VirusScanService;
import cc.tmp0.service.AnalyticsService;
import cc.tmp0.service.DiscordOAuthService;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.service.SnippetService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class ScheduledTasks {

    private final FileStorageService fileStorageService;
    private final SnippetService snippetService;
    private final AnalyticsService analyticsService;
    private final DiscordOAuthService discordOAuthService;
    private final VirusScanService virusScanService;

    @org.springframework.beans.factory.annotation.Value("${app.analytics.retention-days:400}")
    private int analyticsRetentionDays;

    /**
     * Scheduler threads are virtual (spring.threads.virtual.enabled) and the pool holds
     * five of them, so the two sweeps simply run in sequence on one of them. An extra
     * executor plus CompletableFuture.join() only added indirection: join() blocked the
     * scheduler thread until both finished anyway.
     */
    @Scheduled(fixedRate = 300_000) // Every 5 minutes
    public void cleanupExpiredFiles() {
        log.debug("Running scheduled cleanup tasks...");
        run("File", fileStorageService::cleanupExpiredFiles);
        run("Snippet", snippetService::cleanupExpiredSnippets);
    }

    /**
     * Fixed delay rather than rate: a run scans up to a batch of files one after the other,
     * and a slow run must not overlap the next one.
     */
    @Scheduled(fixedDelay = 300_000, initialDelay = 300_000) // 5 minutes after the last run ended
    public void retryUnfinishedScans() {
        run("Scan retry", virusScanService::retryUnfinishedScans);
    }

    /**
     * Reconciles the upload directory with the database. Runs hourly rather than every
     * five minutes: it lists the whole directory, and orphans only appear when a delete
     * fails, which is rare.
     */
    @Scheduled(fixedRate = 3_600_000, initialDelay = 600_000) // hourly, 10 min after boot
    public void sweepOrphanedFiles() {
        run("Orphan sweep", fileStorageService::sweepOrphanedFiles);
    }

    /**
     * Trims the analytics event log. It is the only table here that grows without an
     * expiry of its own — every page view appends a row — so without this sweep it
     * would outgrow the content tables it describes. Daily is often enough: the
     * retention window is measured in months, and the delete is a single ranged
     * statement over an indexed column.
     */
    @Scheduled(fixedRate = 86_400_000, initialDelay = 1_800_000) // daily, 30 min after boot
    public void purgeOldAnalytics() {
        run("Analytics retention", () -> analyticsService.purgeOlderThan(analyticsRetentionDays));
    }

    @Scheduled(fixedRate = 86_400_000, initialDelay = 1_800_000) // daily, 30 min after boot
    public void deleteInactiveAccounts() {
        run("Inactive accounts", discordOAuthService::deleteInactiveAccounts);
    }

    /** Runs one cleanup task, logging rather than propagating failures. */
    private static void run(String name, Runnable task) {
        try {
            task.run();
        } catch (Exception e) {
            log.error("{} cleanup failed", name, e);
        }
    }
}
