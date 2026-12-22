package cc.tmp0.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Brute force protection for file password attempts.
 *
 * Uses Caffeine cache with automatic TTL expiry instead of CopyOnWriteArrayList,
 * which was O(n) per write due to full array copy on every add().
 * Caffeine provides O(1) amortized operations and automatic cleanup —
 * the @Scheduled cleanup method is no longer needed.
 */
@Service
@Slf4j
public class BruteForceProtectionService {

    private static final int MAX_FAILED_ATTEMPTS = 5;

    // fileId -> current failed attempt count (auto-expires after 1 hour)
    private final Cache<String, AtomicInteger> failedAttempts = Caffeine.newBuilder()
            .maximumSize(50_000)
            .expireAfterWrite(Duration.ofHours(1))
            .build();

    // Track files currently being deleted to prevent race conditions
    private final Set<String> filesBeingDeleted = ConcurrentHashMap.newKeySet();

    /** Password checks that are running right now, per file. */
    private final ConcurrentHashMap<String, Integer> checksInProgress = new ConcurrentHashMap<>();

    /**
     * Asks for one password check. To be called before the password is compared, and paired
     * with {@link #endAttempt} once the outcome has been recorded.
     *
     * <p>Counting failures alone is not a limit: a wrong guess is only counted after it has
     * been compared, so sixty guesses sent at the same moment were all compared before the
     * first of them counted. Here the checks that are still running count as well, so there
     * are never more guesses under way than there are attempts left.
     *
     * @return false if no further check may start right now
     */
    public boolean beginAttempt(String fileId) {
        if (filesBeingDeleted.contains(fileId)) {
            return false;
        }
        boolean[] admitted = new boolean[1];
        checksInProgress.compute(fileId, (key, running) -> {
            int inProgress = running == null ? 0 : running;
            AtomicInteger failed = failedAttempts.getIfPresent(fileId);
            if ((failed == null ? 0 : failed.get()) + inProgress >= MAX_FAILED_ATTEMPTS) {
                return running;
            }
            admitted[0] = true;
            return inProgress + 1;
        });
        return admitted[0];
    }

    /** Ends a check begun with {@link #beginAttempt}. A failure has to be recorded before this is called. */
    public void endAttempt(String fileId) {
        checksInProgress.computeIfPresent(fileId, (key, running) -> running <= 1 ? null : running - 1);
    }

    /**
     * Records a failed password attempt for a file.
     * Zero-knowledge: No IP addresses recorded or logged.
     * @return true if the file should be deleted (threshold exceeded)
     */
    public boolean recordFailedAttempt(String fileId) {
        ClientSignals.mark(ClientSignals.Signal.AUTH_FAIL);
        // If file is already being deleted, don't trigger another deletion
        if (filesBeingDeleted.contains(fileId)) {
            log.debug("File {} is already being deleted, skipping", fileId);
            return false;
        }

        AtomicInteger counter = failedAttempts.get(fileId, k -> new AtomicInteger(0));
        int attempts = counter.incrementAndGet();

        // Zero-knowledge: Only log attempt count, no identifying information
        log.debug("Failed attempt ({}/{})", attempts, MAX_FAILED_ATTEMPTS);

        // Check if threshold exceeded
        if (attempts >= MAX_FAILED_ATTEMPTS) {
            log.info("Max attempts reached - file will be deleted");
            failedAttempts.invalidate(fileId);
            filesBeingDeleted.add(fileId);
            return true;
        }

        return false;
    }

    /**
     * Called after deletion attempt completes (success or failure)
     */
    public void markDeletionComplete(String fileId) {
        filesBeingDeleted.remove(fileId);
    }

    /**
     * Clears failed attempts for a file (e.g., after successful download or deletion)
     */
    public void clearAttempts(String fileId) {
        failedAttempts.invalidate(fileId);
    }

    /**
     * Gets the remaining attempts before file deletion
     */
    public int getRemainingAttempts(String fileId) {
        AtomicInteger counter = failedAttempts.getIfPresent(fileId);
        if (counter == null) {
            return MAX_FAILED_ATTEMPTS;
        }
        return MAX_FAILED_ATTEMPTS - counter.get();
    }
}
