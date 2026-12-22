package cc.tmp0.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.regex.Pattern;

/**
 * Shared utility methods for cryptographically secure token generation,
 * expiry time calculation, and filename handling.
 *
 * Centralizes logic previously duplicated across FileStorageService,
 * ChunkUploadService and SnippetService.
 */
public final class SecureTokenUtil {

    private static final String ALPHANUMERIC_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /** Compiled pattern for alphanumeric input validation. */
    public static final Pattern ALPHANUMERIC = Pattern.compile("^[a-zA-Z0-9]+$");

    private static final Set<String> VALID_STORAGE_TIMES =
            Set.of("1h", "6h", "12h", "1d", "3d", "7d", "14d", "30d");

    private SecureTokenUtil() {} // utility class

    /**
     * Generates a cryptographically secure random string of the given length
     * using the full alphanumeric charset (62 characters).
     *
     * @param length desired length of the token
     * @return random alphanumeric string
     */
    public static String generateToken(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(ALPHANUMERIC_CHARS.charAt(SECURE_RANDOM.nextInt(ALPHANUMERIC_CHARS.length())));
        }
        return sb.toString();
    }

    /**
     * Generates a 12-character file/snippet/session ID.
     * 62^12 = 3.22 × 10^21 combinations.
     */
    public static String generateId() {
        return generateToken(12);
    }

    /**
     * Generates a 32-character delete token.
     * 62^32 = 2.27 × 10^57 combinations.
     */
    public static String generateDeleteToken() {
        return generateToken(32);
    }

    /**
     * A storage time as one of the known codes: the value itself if it is one, "7d" for
     * anything else, null included. For callers that keep the value around before using it;
     * whatever a client sends here is otherwise an unbounded string.
     */
    public static String normalizeStorageTime(String storageTime) {
        return storageTime != null && VALID_STORAGE_TIMES.contains(storageTime) ? storageTime : "7d";
    }

    /**
     * Calculates expiry time from a storage time string (e.g. "1h", "7d").
     * Defaults to 7 days for null, empty, or invalid values.
     *
     * @param storageTime the storage time code
     * @return the calculated expiry LocalDateTime
     */
    public static LocalDateTime calculateExpiryTime(String storageTime) {
        if (storageTime == null || storageTime.isEmpty() || !VALID_STORAGE_TIMES.contains(storageTime)) {
            storageTime = "7d";
        }

        LocalDateTime now = LocalDateTime.now();
        return switch (storageTime) {
            case "1h" -> now.plusHours(1);
            case "6h" -> now.plusHours(6);
            case "12h" -> now.plusHours(12);
            case "1d" -> now.plusDays(1);
            case "3d" -> now.plusDays(3);
            case "7d" -> now.plusDays(7);
            case "14d" -> now.plusDays(14);
            case "30d" -> now.plusDays(30);
            default -> now.plusDays(7);
        };
    }

    /**
     * Truncates a filename while preserving the file extension.
     *
     * @param fileName the original filename
     * @param maxLength maximum allowed length
     * @return truncated filename or "unnamed" if null
     */
    public static String truncateFileName(String fileName, int maxLength) {
        if (fileName == null) return "unnamed";
        if (fileName.length() <= maxLength) return fileName;

        int dotIndex = fileName.lastIndexOf('.');
        if (dotIndex > 0 && dotIndex < fileName.length() - 1) {
            String extension = fileName.substring(dotIndex);
            if (extension.length() < maxLength - 10) {
                return fileName.substring(0, maxLength - extension.length()) + extension;
            }
        }
        return fileName.substring(0, maxLength);
    }

    /**
     * Constant-time string comparison to prevent timing attacks.
     * Uses JDK's MessageDigest.isEqual() which is guaranteed constant-time.
     *
     * @return true if both strings are non-null and equal
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Validates that a string is non-null, exactly {@code length} characters,
     * and purely alphanumeric. Used for file IDs and snippet IDs.
     */
    public static boolean isValidAlphanumericId(String id, int length) {
        return id != null && id.length() == length && ALPHANUMERIC.matcher(id).matches();
    }

    /**
     * Validates a 32-character alphanumeric delete token.
     */
    public static boolean isValidDeleteToken(String token) {
        return isValidAlphanumericId(token, 32);
    }

    /**
     * Adds a constant-time delay to prevent timing attacks.
     * Ensures the elapsed time since {@code startTimeMillis} is at least
     * {@code minResponseTimeMs}. Uses LockSupport.parkNanos which is
     * virtual-thread-friendly (no carrier pinning).
     */
    public static void addConstantTimeDelay(long startTimeMillis, long minResponseTimeMs) {
        long elapsed = System.currentTimeMillis() - startTimeMillis;
        long remaining = minResponseTimeMs - elapsed;
        if (remaining > 0) {
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(remaining));
        }
    }
}
