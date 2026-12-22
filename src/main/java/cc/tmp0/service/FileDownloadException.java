package cc.tmp0.service;

/**
 * Typed exceptions for file download failures, replacing fragile
 * {@code RuntimeException} message-string matching in the download flow.
 *
 * Each subclass maps to a specific HTTP status and error response,
 * eliminating the risk of a typo silently breaking error routing.
 */
public sealed class FileDownloadException extends RuntimeException {

    public FileDownloadException(String message) {
        super(message);
    }

    /** File does not exist in the database. */
    public static final class FileNotFoundException extends FileDownloadException {
        public FileNotFoundException() { super("File not found"); }
    }

    /** File exists but has passed its expiration time. */
    public static final class FileExpiredException extends FileDownloadException {
        public FileExpiredException() { super("File has expired"); }
    }

    /** File has reached the maximum number of allowed downloads. */
    public static final class MaxDownloadsReachedException extends FileDownloadException {
        public MaxDownloadsReachedException() { super("Maximum download limit reached"); }
    }

    /** Server-side password is required but was not provided. */
    public static final class PasswordRequiredException extends FileDownloadException {
        public PasswordRequiredException() { super("Password required"); }
    }

    /** Provided password does not match the stored hash. */
    public static final class InvalidPasswordException extends FileDownloadException {
        public InvalidPasswordException() { super("Invalid password"); }
    }

    /** Physical file is missing from disk despite existing in the database. */
    public static final class FileNotOnDiskException extends FileDownloadException {
        public FileNotOnDiskException() { super("File not found on disk"); }
    }

    /** Virus scan flagged the file as infected. */
    public static final class VirusDetectedException extends FileDownloadException {
        public VirusDetectedException(String virusName) {
            super("File blocked: virus detected (" + virusName + ")");
        }
    }

    /** The virus scan has no verdict yet, so the file is held back for now. */
    public static final class ScanNotFinishedException extends FileDownloadException {
        private final int retryAfterSeconds;

        public ScanNotFinishedException(String message, int retryAfterSeconds) {
            super(message);
            this.retryAfterSeconds = retryAfterSeconds;
        }

        public int getRetryAfterSeconds() {
            return retryAfterSeconds;
        }
    }

    /** The file's SHA-256 is on the hash blocklist. */
    public static final class FileBlockedException extends FileDownloadException {
        public FileBlockedException(String details) {
            super("This file has been blocked. " + details);
        }
    }
}
