package cc.tmp0.event;

/**
 * Published after a file has been served for download.
 * Consumed by StreamingApiController to push live download counts to SSE subscribers.
 */
public record FileDownloadedEvent(String fileId, int downloadCount, Integer maxDownloads) {}
