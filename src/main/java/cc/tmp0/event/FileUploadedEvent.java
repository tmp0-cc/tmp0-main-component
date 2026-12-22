package cc.tmp0.event;

/**
 * Published after a file upload transaction commits.
 * Consumed by VirusScanService to trigger async scanning without Thread.sleep hacks.
 */
public record FileUploadedEvent(String fileId) {}
