package cc.tmp0.util;

/**
 * Maps user-facing expiration parameters (e.g., "1hour", "1w", "month") to
 * canonical internal storage-time codes understood by {@link SecureTokenUtil#calculateExpiryTime}.
 *
 * Centralizes the mapping previously duplicated across SnippetController,
 * SnippetController and ApiUploadController.
 */
public final class ExpiresParamMapper {

    private ExpiresParamMapper() {}

    /**
     * Maps a user-supplied expiration string to a canonical storage-time code.
     *
     * @param expires the raw expiration value from the user (e.g., "1hour", "1w", "month")
     * @param defaultValue the code to return when {@code expires} is null, empty, or unrecognized
     * @return a canonical code like "1h", "6h", "12h", "1d", "3d", "7d", "14d", "30d"
     */
    public static String map(String expires, String defaultValue) {
        if (expires == null || expires.isEmpty()) {
            return defaultValue;
        }
        return switch (expires.toLowerCase()) {
            case "1h", "1hour", "hour" -> "1h";
            case "6h", "6hours" -> "6h";
            case "12h", "12hours" -> "12h";
            case "1d", "1day", "day", "24h" -> "1d";
            case "3d", "3days" -> "3d";
            case "7d", "7days", "week", "1w" -> "7d";
            case "14d", "14days", "2w", "2weeks" -> "14d";
            case "30d", "30days", "month", "1m" -> "30d";
            default -> defaultValue;
        };
    }

    /**
     * Convenience overload that defaults to "7d" when the input is unrecognized.
     */
    public static String map(String expires) {
        return map(expires, "7d");
    }
}
