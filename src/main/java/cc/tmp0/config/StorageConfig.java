package cc.tmp0.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "storage")
@Data
public class StorageConfig {

    private String uploadDir = "./data/uploads";
    private String chunksDir = "./data/chunks";
    private long maxTotalStorageBytes = 900L * 1024 * 1024 * 1024; // 900 GB
    private long maxFileSizeBytes = 2L * 1024 * 1024 * 1024; // 2 GB

    private Chunked chunked = new Chunked();
    private S3 s3 = new S3();

    /**
     * Where the encrypted uploads are kept. Everything below the prefix belongs to this
     * server: it is emptied at every start, like the upload directory used to be.
     */
    @Data
    public static class S3 {
        /** Empty for AWS itself; the URL of the store for MinIO, R2, Hetzner, Wasabi and the like. */
        private String endpoint = "";
        private String region = "us-east-1";
        private String bucket = "";
        private String prefix = "uploads/";
        /** Empty: the AWS default chain (AWS_ACCESS_KEY_ID, profile, instance role). */
        private String accessKey = "";
        private String secretKey = "";
        /** bucket in the path rather than the host name; MinIO needs it. */
        private boolean pathStyle = false;
    }

    /**
     * Chunked upload parameters. These are the single source of truth: ChunkUploadService
     * enforces them, and /api/upload/init and /api/v2/config both advertise them, so a
     * client that follows either endpoint is guaranteed to be accepted.
     *
     * chunkSizeBytes × maxChunks must stay >= maxFileSizeBytes, otherwise large uploads
     * pass the controller's size check and then fail with "Too many chunks".
     */
    @Data
    public static class Chunked {
        private boolean enabled = true;
        private long chunkSizeBytes = 5L * 1024 * 1024; // 5 MB per chunk
        /**
         * Chunks of the public upload API, and the largest file it takes in one request.
         * Must stay well below Cloudflare's 100 MB per request.
         */
        private long apiChunkSizeBytes = 50L * 1024 * 1024;
        private int maxChunks = 440; // 440 chunks × 5MB = 2.2 GB, covers the 2 GB file limit
        private int sessionTimeoutMinutes = 60; // 1 hour to complete upload
        private int parallelUploads = 3; // Concurrent chunk uploads
        private int cleanupIntervalMinutes = 15; // Cleanup stale sessions
    }

    /**
     * Get human-readable max file size.
     */
    public String getMaxFileSizeHuman() {
        long gb = maxFileSizeBytes / (1024 * 1024 * 1024);
        if (gb > 0) {
            return gb + " GB";
        }
        long mb = maxFileSizeBytes / (1024 * 1024);
        return mb + " MB";
    }
}
