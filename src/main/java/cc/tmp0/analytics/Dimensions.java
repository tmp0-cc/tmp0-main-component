package cc.tmp0.analytics;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Derives the coarse grouping labels stored in {@code analytics_events.dimension}.
 *
 * <p>The whole point of these helpers is to throw information away. A file name is
 * user data and may identify a person or a document; its extension is a category.
 * A URL path contains ids that point at individual uploads; its route template does
 * not. Everything recorded for statistics goes through here first, so the rule that
 * a dimension must never be specific enough to identify one item is enforced in one
 * place rather than at every call site. The single exception, {@link #blogPost}, names
 * one of the team's own published pages, never anything a visitor put on the service.
 */
public final class Dimensions {

    private Dimensions() {
    }

    /** Longest extension we treat as real; anything beyond is almost certainly not one. */
    private static final int MAX_EXTENSION_LENGTH = 12;

    /** Width of {@code analytics_events.dimension}. */
    public static final int MAX_LENGTH = 40;

    /** Hex digits of the hash that keeps a shortened blog key unique. */
    private static final int BLOG_KEY_HASH_LENGTH = 8;

    /**
     * Key under which views of one blog post are counted: the slug itself.
     *
     * <p>This is the one dimension that names a single item, and deliberately so. A blog
     * post is a page the team published, not something a visitor uploaded, so knowing
     * which post was read says nothing about who read it.
     *
     * <p>Slugs may be up to 80 characters, twice the column width. A longer slug keeps a
     * readable prefix and ends in a short hash of the whole slug, so two long posts that
     * start alike are still counted apart. The same slug always gives the same key, which
     * is how the statistics page maps the counts back onto posts.
     */
    public static String blogPost(String slug) {
        if (slug == null || slug.isBlank()) {
            return "none";
        }
        String normalised = slug.strip().toLowerCase(Locale.ROOT);
        if (normalised.length() <= MAX_LENGTH) {
            return normalised;
        }
        String prefix = normalised.substring(0, MAX_LENGTH - BLOG_KEY_HASH_LENGTH - 1);
        return prefix + '~' + shortHash(normalised);
    }

    private static String shortHash(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, BLOG_KEY_HASH_LENGTH);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    /**
     * File extension without the dot, lower-cased. Returns {@code "none"} for files
     * without one — never the file name itself, and never null, so the grouping
     * stays complete.
     */
    public static String extensionOf(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return "none";
        }
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return "none";
        }
        String ext = fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
        if (ext.length() > MAX_EXTENSION_LENGTH || !ext.chars().allMatch(Character::isLetterOrDigit)) {
            return "other";
        }
        return ext;
    }

    /**
     * Route template for a request path: {@code /d/aB3xY9} becomes {@code /d/*}.
     *
     * <p>Collapsing the id is what makes page-view statistics safe to keep. Storing
     * the raw path would turn the analytics table into a log of which upload was
     * viewed and when — exactly the record the rest of the service avoids keeping.
     */
    public static String routeOf(String path) {
        if (path == null || path.isBlank() || "/".equals(path)) {
            return "/";
        }
        String trimmed = path.length() > 1 && path.endsWith("/")
                ? path.substring(0, path.length() - 1)
                : path;

        String[] segments = trimmed.split("/");
        StringBuilder route = new StringBuilder();
        for (String segment : segments) {
            if (segment.isEmpty()) {
                continue;
            }
            route.append('/').append(looksLikeId(segment) ? "*" : segment.toLowerCase(Locale.ROOT));
        }
        return route.isEmpty() ? "/" : route.toString();
    }

    /**
     * Treats a segment as an id when it could be one of this service's generated
     * tokens: file and snippet ids are 12 chars, transfer rooms 8, and anything
     * containing a digit is suspect. Erring towards masking is deliberate — a
     * wrongly masked route costs a little detail, a wrongly kept one leaks.
     */
    private static boolean looksLikeId(String segment) {
        if (segment.length() >= 6 && segment.chars().allMatch(Character::isLetterOrDigit)
                && segment.chars().anyMatch(Character::isDigit)) {
            return true;
        }
        return segment.length() > 20;
    }
}
