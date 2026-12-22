package cc.tmp0.event;

/**
 * Published after a file has been removed, whether by expiry, burn-after-reading,
 * or an explicit delete. Consumed by StreamingApiController to close SSE streams.
 */
public record FileDeletedEvent(String fileId, String reason) {}
