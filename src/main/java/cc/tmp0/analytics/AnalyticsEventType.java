package cc.tmp0.analytics;

/**
 * Every measurable thing that happens in tmp0.cc, across all three sub-features
 * (file upload/download, paste, direct transfer) plus site-wide traffic.
 *
 * <p>The enum name is what lands in {@code analytics_events.event_type}, so names
 * are append-only: renaming one orphans every historical row that used it.
 */
public enum AnalyticsEventType {

    // --- Files -------------------------------------------------------------
    /** A file finished uploading and was persisted. sizeBytes = file size, dimension = extension. */
    FILE_UPLOAD(Category.FILE),
    /** File content was actually served. sizeBytes = file size, dimension = extension. */
    FILE_DOWNLOAD(Category.FILE),
    /** A download page was opened (metadata shown, content not necessarily fetched). */
    FILE_VIEW(Category.FILE),
    /** Removed on purpose — by owner token or admin. dimension = reason. */
    FILE_DELETE(Category.FILE),
    /** Removed by the system: TTL reached, max downloads hit, or burn-after-reading. */
    FILE_EXPIRE(Category.FILE),

    // --- Paste / snippets --------------------------------------------------
    /** A snippet was created. sizeBytes = character count, dimension = language. */
    SNIPPET_CREATE(Category.SNIPPET),
    /** Snippet content was retrieved. sizeBytes = character count, dimension = language. */
    SNIPPET_VIEW(Category.SNIPPET),
    SNIPPET_DELETE(Category.SNIPPET),
    SNIPPET_EXPIRE(Category.SNIPPET),

    // --- Direct transfer (WebRTC) -----------------------------------------
    /** A sender opened a transfer room. */
    TRANSFER_ROOM_CREATED(Category.TRANSFER),
    /** A receiver joined a room — the point where a transfer becomes possible. */
    TRANSFER_PEER_JOINED(Category.TRANSFER),
    /** A room ended with both peers having been connected. */
    TRANSFER_COMPLETED(Category.TRANSFER),
    /** A room ended without a second peer ever joining. */
    TRANSFER_ABANDONED(Category.TRANSFER),

    // --- Site traffic ------------------------------------------------------
    /** An HTML page was served. dimension = route template, never a real id. */
    PAGE_VIEW(Category.SITE),
    /** A Discord login completed. */
    LOGIN(Category.SITE),
    /**
     * A visitor opened a published blog post. dimension = {@link Dimensions#blogPost post key}.
     * Not counted for crawlers, link previews, prefetches or team members.
     */
    BLOG_POST_VIEW(Category.SITE),

    // --- Security / integrity ---------------------------------------------
    /** An upload was rejected or quarantined by the virus scanner. */
    VIRUS_BLOCKED(Category.SECURITY),
    /** An upload was refused by the hash blocklist or file policy. dimension = reason. */
    UPLOAD_REJECTED(Category.SECURITY),
    /** A request was throttled by the rate limiter. dimension = bucket. */
    RATE_LIMITED(Category.SECURITY);

    /** Groups event types into the sections the stats page renders. */
    public enum Category { FILE, SNIPPET, TRANSFER, SITE, SECURITY }

    private final Category category;

    AnalyticsEventType(Category category) {
        this.category = category;
    }

    public Category category() {
        return category;
    }
}
