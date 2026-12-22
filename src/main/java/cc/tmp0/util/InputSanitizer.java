package cc.tmp0.util;

import java.util.Map;
import java.util.Set;

/**
 * Shared input sanitization and content-safety utilities.
 *
 * Centralizes text clean-up, filename sanitization, and content type
 * checking logic previously duplicated across multiple controllers.
 */
public final class InputSanitizer {

    private InputSanitizer() {} // utility class

    private static final Set<String> PREVIEWABLE_IMAGE_TYPES = Set.of(
            "image/png", "image/jpeg", "image/jpg", "image/gif",
            "image/webp", "image/svg+xml"
    );

    /**
     * Cleans up free text a visitor typed (a note, a title) for storing it: surrounding
     * whitespace goes, and so do control characters other than tab and line break, which no
     * text needs and PostgreSQL will not store (a NUL character fails the insert).
     *
     * <p>The text is stored as it was written and escaped where it is shown; every page
     * renders it through Thymeleaf's th:text, and the API returns it as JSON. It used to be
     * HTML-escaped here as well, on the way in. Shown through th:text that is escaped a
     * second time, so "Grüße & Dank" reached the recipient as
     * "Gr&amp;uuml;&amp;szlig;e &amp;amp; Dank", and API clients got entities in what should
     * be plain text.
     *
     * @return the cleaned text, or null if input is null
     */
    public static String sanitizeInput(String input) {
        if (input == null) return null;
        StringBuilder cleaned = null;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            boolean drop = (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F;
            if (drop && cleaned == null) {
                cleaned = new StringBuilder(input.length()).append(input, 0, i);
            } else if (!drop && cleaned != null) {
                cleaned.append(c);
            }
        }
        return (cleaned != null ? cleaned.toString() : input).trim();
    }

    /**
     * Checks if the MIME type is a previewable image type.
     * Used by PageController and FileStorageService for preview eligibility.
     */
    public static boolean isPreviewableImageType(String mimeType) {
        return mimeType != null && PREVIEWABLE_IMAGE_TYPES.contains(mimeType.toLowerCase());
    }

    private static final Map<String, String> PREVIEW_TYPE_BY_EXTENSION = Map.of(
            "png", "image/png",
            "jpg", "image/jpeg",
            "jpeg", "image/jpeg",
            "gif", "image/gif",
            "webp", "image/webp",
            "svg", "image/svg+xml");

    /**
     * The image type a preview is served as, or null if the file is not previewable. Always one
     * of the fixed image types — never whatever the uploader declared — because serving an
     * uploaded "x.png" as its declared text/html would run it as a page on this origin.
     */
    public static String previewImageType(String contentType, String detectedMimeType, String fileName) {
        for (String candidate : new String[] {contentType, detectedMimeType}) {
            if (isPreviewableImageType(candidate)) {
                String type = candidate.toLowerCase();
                return "image/jpg".equals(type) ? "image/jpeg" : type;
            }
        }
        if (fileName != null) {
            int lastDot = fileName.lastIndexOf('.');
            if (lastDot > 0) {
                return PREVIEW_TYPE_BY_EXTENSION.get(fileName.substring(lastDot + 1).toLowerCase());
            }
        }
        return null;
    }

    /**
     * Sanitizes a filename for use in Content-Disposition headers.
     * Single-pass character replacement avoiding intermediate String allocations.
     * Truncates to 200 chars while preserving the file extension.
     */
    public static String sanitizeFileName(String fileName) {
        if (fileName == null || fileName.isEmpty()) return "download";

        char[] chars = fileName.toCharArray();
        int len = Math.min(chars.length, 200);
        for (int i = 0; i < len; i++) {
            char c = chars[i];
            if (c <= 0x1F || c == '/' || c == '\\' || c == '"' || c == '\'' ||
                c == ';' || c == '=' || c == '\0' || c == '\t') {
                chars[i] = '_';
            }
        }

        String sanitized;
        if (len < chars.length) {
            int dotIndex = fileName.lastIndexOf('.');
            if (dotIndex > 0 && dotIndex > fileName.length() - 10) {
                // Preserve extension when truncating — use StringBuilder to avoid intermediate String
                String ext = fileName.substring(dotIndex);
                int nameLen = 200 - ext.length();
                sanitized = new StringBuilder(200)
                        .append(chars, 0, nameLen)
                        .append(ext)
                        .toString();
            } else {
                sanitized = new String(chars, 0, 200);
            }
        } else {
            sanitized = new String(chars);
        }

        return sanitized.isEmpty() ? "download" : sanitized;
    }
}
