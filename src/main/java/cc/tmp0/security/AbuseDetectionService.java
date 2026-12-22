package cc.tmp0.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Abuse detection service that monitors for suspicious patterns:
 * - Rapid successive failed authentication attempts
 * - Unusually high upload volumes
 * - Repeated uploads of identical content (hash duplication)
 * - Scanning behavior (rapid file info requests to enumerate IDs)
 *
 * When abuse is detected, the IP is temporarily blocked. The team can also block a client
 * by hand from the statistics page, for longer or until the next restart.
 *
 * <p>Every key is the HMAC hash of a client address ({@link RateLimiterService#hashIp}),
 * never the address itself, and nothing here is written to disk.
 */
@Service
@Slf4j
public class AbuseDetectionService {

    /** Where a block came from. */
    public static final String SOURCE_AUTOMATIC = "automatic";
    public static final String SOURCE_TEAM = "team";

    /**
     * One block.
     *
     * @param until  null for a block that lasts until the next restart
     * @param source {@link #SOURCE_AUTOMATIC} or {@link #SOURCE_TEAM}
     * @param by     the team member who set it, null for automatic blocks
     */
    public record Block(String clientHash, Instant since, Instant until, String reason, String source, String by) {
        public boolean untilRestart() {
            return until == null;
        }

        /** Seconds left, or -1 for a block that lasts until the next restart. */
        public long remainingSeconds() {
            return until == null ? -1 : Math.max(0, Duration.between(Instant.now(), until).toSeconds());
        }

        boolean outlasts(Instant other) {
            return until == null || (other != null && until.isAfter(other));
        }
    }

    // Every block expires at its own time. "Until restart" still needs a finite duration
    // for Caffeine; ten years is longer than any process lives.
    private static final long UNTIL_RESTART_NANOS = Duration.ofDays(3650).toNanos();

    private final Cache<String, Block> blocks = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfter(new Expiry<String, Block>() {
                @Override
                public long expireAfterCreate(String key, Block block, long currentTime) {
                    return nanosLeft(block);
                }

                @Override
                public long expireAfterUpdate(String key, Block block, long currentTime, long currentDuration) {
                    return nanosLeft(block);
                }

                @Override
                public long expireAfterRead(String key, Block block, long currentTime, long currentDuration) {
                    return currentDuration;
                }
            })
            .build();

    // Abuse score tracking: auto-expires after 3x decay period
    private final Cache<String, AbuseScore> abuseScores = Caffeine.newBuilder()
            .maximumSize(50_000)
            .expireAfterWrite(Duration.ofSeconds(SCORE_DECAY_SECONDS * 3))
            .build();

    // Thresholds
    // Multiplied by app.detection.tolerance, like the thresholds of BotPatternService
    private static final int ABUSE_SCORE_THRESHOLD = 100;
    private static final long BLOCK_DURATION_SECONDS = 900; // 15 minutes
    private static final long SCORE_DECAY_SECONDS = 300;    // Scores decay after 5 minutes

    private final int blockScore;

    public AbuseDetectionService(@Value("${app.detection.tolerance:1.0}") double tolerance) {
        this.blockScore = (int) Math.ceil(ABUSE_SCORE_THRESHOLD * tolerance);
    }

    // Score weights for different abuse patterns
    private static final int SCORE_FAILED_AUTH = 15;
    private static final int SCORE_RAPID_UPLOAD = 5;
    private static final int SCORE_DUPLICATE_CONTENT = 10;
    private static final int SCORE_SCANNING = 8;
    private static final int SCORE_RATE_LIMIT_HIT = 3;

    private static long nanosLeft(Block block) {
        if (block.until() == null) {
            return UNTIL_RESTART_NANOS;
        }
        return Math.max(0, Duration.between(Instant.now(), block.until()).toNanos());
    }

    /**
     * Check if an IP is currently blocked due to abuse.
     */
    public boolean isBlocked(String ipHash) {
        return ipHash != null && blocks.getIfPresent(ipHash) != null;
    }

    /** The block in force for a client, if any. */
    public Optional<Block> findBlock(String ipHash) {
        return ipHash == null ? Optional.empty() : Optional.ofNullable(blocks.getIfPresent(ipHash));
    }

    /** Every block in force, the most recent first. */
    public List<Block> activeBlocks() {
        return blocks.asMap().values().stream()
                .sorted(Comparator.comparing(Block::since).reversed())
                .toList();
    }

    /**
     * Blocks a client by hand. Replaces any block already in force, so the team can both
     * lengthen and shorten one.
     *
     * @param duration null to block until the next restart
     */
    public Block block(String ipHash, Duration duration, String reason, String by) {
        Instant now = Instant.now();
        Block block = new Block(ipHash, now, duration == null ? null : now.plus(duration),
                reason == null || reason.isBlank() ? "Blocked by the team" : reason.strip(), SOURCE_TEAM, by);
        blocks.put(ipHash, block);
        log.warn("Client blocked by the team: {} ({})", shortId(ipHash),
                duration == null ? "until restart" : duration);
        return block;
    }

    /** @return false when the client was not blocked */
    public boolean unblock(String ipHash) {
        Block removed = ipHash == null ? null : blocks.asMap().remove(ipHash);
        if (removed != null) {
            abuseScores.invalidate(ipHash);
            log.info("Client unblocked: {}", shortId(ipHash));
        }
        return removed != null;
    }

    /** Clears a client's abuse score, so a false alarm does not end in an automatic block after all. */
    public void resetScore(String ipHash) {
        if (ipHash != null) {
            abuseScores.invalidate(ipHash);
        }
    }

    /**
     * Record a failed authentication attempt.
     */
    public void recordFailedAuth(String ipHash) {
        ClientSignals.mark(ClientSignals.Signal.AUTH_FAIL);
        addScore(ipHash, SCORE_FAILED_AUTH, "failed_auth");
    }

    /**
     * Record a rapid upload pattern.
     */
    public void recordRapidUpload(String ipHash) {
        addScore(ipHash, SCORE_RAPID_UPLOAD, "rapid_upload");
    }

    /**
     * Record duplicate content upload.
     */
    public void recordDuplicateContent(String ipHash) {
        addScore(ipHash, SCORE_DUPLICATE_CONTENT, "duplicate_content");
    }

    /**
     * Record scanning behavior (rapid enumeration of file IDs).
     */
    public void recordScanning(String ipHash) {
        addScore(ipHash, SCORE_SCANNING, "scanning");
    }

    /**
     * Record that a rate limit was hit (mild indicator).
     */
    public void recordRateLimitHit(String ipHash) {
        addScore(ipHash, SCORE_RATE_LIMIT_HIT, "rate_limit_hit");
    }

    /**
     * Get current abuse score for an IP.
     */
    public int getAbuseScore(String ipHash) {
        AbuseScore score = ipHash == null ? null : abuseScores.getIfPresent(ipHash);
        if (score == null) return 0;
        return score.score.get();
    }

    /**
     * Get remaining block time in seconds: 0 if not blocked, -1 if blocked until restart.
     */
    public long getRemainingBlockTime(String ipHash) {
        return findBlock(ipHash).map(Block::remainingSeconds).orElse(0L);
    }

    private void addScore(String ipHash, int points, String reason) {
        if (ipHash == null) {
            return;
        }
        AbuseScore score = abuseScores.get(ipHash, k -> new AbuseScore());

        // Synchronize on score instance to make decay + add + threshold check atomic
        // Prevents double-decay race where two threads both see stale lastUpdate
        int newScore;
        long now;
        synchronized (score) {
            now = System.currentTimeMillis() / 1000;

            // Decay old scores
            if (now - score.lastUpdate > SCORE_DECAY_SECONDS) {
                int decayed = (int) ((now - score.lastUpdate) / SCORE_DECAY_SECONDS) * 20;
                int current = score.score.get();
                score.score.set(Math.max(0, current - decayed));
            }

            newScore = score.score.addAndGet(points);
            score.lastUpdate = now;

            if (newScore >= blockScore) {
                score.score.set(0);
            }
        }

        if (newScore >= blockScore) {
            Instant since = Instant.now();
            Instant until = since.plusSeconds(BLOCK_DURATION_SECONDS);
            // Never shorten a longer block the team has set
            blocks.asMap().compute(ipHash, (key, existing) -> existing != null && existing.outlasts(until)
                    ? existing
                    : new Block(ipHash, since, until, "Abuse score reached (" + reason + ")", SOURCE_AUTOMATIC, null));
            log.warn("IP blocked for abuse: score={}, reason={}", newScore, reason);
        }
    }

    /** First eight hex digits, prefixed: how a client appears on the team page and in logs. */
    public static String shortId(String ipHash) {
        if (ipHash == null || ipHash.length() < 8) {
            return "c-unknown";
        }
        return "c-" + ipHash.substring(0, 8);
    }

    /**
     * Trigger Caffeine eviction of expired entries every 5 minutes.
     */
    @Scheduled(fixedRate = 300000)
    public void cleanup() {
        blocks.cleanUp();
        abuseScores.cleanUp();
    }

    private static class AbuseScore {
        final AtomicInteger score = new AtomicInteger(0);
        volatile long lastUpdate = System.currentTimeMillis() / 1000;
    }
}
