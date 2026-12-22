package cc.tmp0.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Generic IP-based brute force protection using Caffeine caches with automatic TTL expiry.
 * Tracks failed attempts by IP hash (for privacy) and blocks IPs after exceeding the threshold.
 *
 * Subclasses configure behavior via constructor parameters:
 * - maxFailedAttempts: threshold before blocking
 * - blockDuration: how long blocked IPs stay blocked
 * - hashSalt: unique salt for IP hashing (prevents cross-service correlation)
 * - logPrefix: descriptive label for log messages
 */
@Slf4j
public abstract class IpBruteForceProtection {

    private static final HexFormat HEX = HexFormat.of();

    private final int maxFailedAttempts;
    private final long blockDurationSeconds;
    private final String hashSalt;
    private final String logPrefix;

    private final Cache<String, String> ipHashCache;
    private final Cache<String, AtomicInteger> failedAttempts;
    private final Cache<String, Boolean> blockedIps;

    protected IpBruteForceProtection(int maxFailedAttempts, Duration blockDuration, String hashSalt, String logPrefix) {
        this.maxFailedAttempts = maxFailedAttempts;
        this.blockDurationSeconds = blockDuration.toSeconds();
        this.hashSalt = hashSalt;
        this.logPrefix = logPrefix;

        this.ipHashCache = Caffeine.newBuilder()
                .maximumSize(10_000)
                .expireAfterAccess(Duration.ofHours(1))
                .build();

        this.failedAttempts = Caffeine.newBuilder()
                .maximumSize(50_000)
                .expireAfterWrite(Duration.ofHours(1))
                .build();

        this.blockedIps = Caffeine.newBuilder()
                .maximumSize(10_000)
                .expireAfterWrite(blockDuration)
                .build();
    }

    public String hashIp(String ip) {
        return ipHashCache.get(ip, this::computeIpHash);
    }

    // A fresh digest per call: with a virtual thread per request a ThreadLocal never hits,
    // and the cache above already keeps this to once per address and hour
    private String computeIpHash(String ip) {
        try {
            String salted = hashSalt + ip;
            return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(salted.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    public boolean isBlocked(String ip) {
        String ipHash = hashIp(ip);
        return blockedIps.getIfPresent(ipHash) != null;
    }

    /**
     * Records a failed attempt.
     * @return true if IP is now blocked
     */
    public boolean recordFailedAttempt(String ip) {
        // A link or delete token that does not exist: one is a typo, many are guessing
        ClientSignals.mark(ClientSignals.Signal.LOOKUP_MISS);
        String ipHash = hashIp(ip);

        AtomicInteger counter = failedAttempts.get(ipHash, k -> new AtomicInteger(0));
        int attempts = counter.incrementAndGet();

        log.debug("{} attempt failed ({}/{})", logPrefix, attempts, maxFailedAttempts);

        if (attempts >= maxFailedAttempts) {
            log.warn("IP blocked due to too many failed {} attempts", logPrefix.toLowerCase());
            blockedIps.put(ipHash, true);
            failedAttempts.invalidate(ipHash);
            return true;
        }

        return false;
    }

    public void clearAttempts(String ip) {
        String ipHash = hashIp(ip);
        failedAttempts.invalidate(ipHash);
    }

    public int getRemainingAttempts(String ip) {
        String ipHash = hashIp(ip);
        AtomicInteger counter = failedAttempts.getIfPresent(ipHash);
        if (counter == null) {
            return maxFailedAttempts;
        }
        return Math.max(0, maxFailedAttempts - counter.get());
    }

    public long getBlockRemainingSeconds(String ip) {
        return isBlocked(ip) ? blockDurationSeconds : 0;
    }
}
