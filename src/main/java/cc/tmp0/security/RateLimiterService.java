package cc.tmp0.security;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.service.AnalyticsService;
import cc.tmp0.util.Hmac;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;

@Service
@lombok.RequiredArgsConstructor
public class RateLimiterService {

    private final AnalyticsService analyticsService;

    @Value("${app.rate-limiter.hmac-secret:}")
    private String configuredHmacSecret;

    private Hmac hmac;

    private static final int MAX_UPLOADS_PER_HOUR = 50;
    private static final int MAX_UPLOADS_PER_MINUTE = 10;
    private static final int MAX_DOWNLOADS_PER_MINUTE = 60;
    private static final int MAX_CHUNKS_PER_MINUTE = 500;
    private static final int MAX_FILE_INFO_PER_MINUTE = 30;
    private static final int MAX_DOWNLOADS_PER_FILE_PER_MINUTE = 50;
    private static final int MAX_API_SNIPPETS_PER_MINUTE = 5;
    private static final int MAX_API_UPLOADS_PER_MINUTE = 10;
    private static final int MAX_API_REQUESTS_PER_MINUTE = 30;
    private static final int MAX_TRANSFER_CONNECTIONS_PER_MINUTE = 20;
    private static final int MAX_VERIFY_REQUESTS_PER_MINUTE = 60;

    // Pre-compiled Bandwidth objects — avoids per-call builder overhead
    private static final Bandwidth BW_UPLOADS_MIN = bw(MAX_UPLOADS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_UPLOADS_HOUR = bw(MAX_UPLOADS_PER_HOUR, Duration.ofHours(1));
    private static final Bandwidth BW_DOWNLOADS_MIN = bw(MAX_DOWNLOADS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_CHUNKS_MIN = bw(MAX_CHUNKS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_FILE_INFO_MIN = bw(MAX_FILE_INFO_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_FILE_DL_MIN = bw(MAX_DOWNLOADS_PER_FILE_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_API_SNIPPETS_MIN = bw(MAX_API_SNIPPETS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_API_UPLOADS_MIN = bw(MAX_API_UPLOADS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_API_REQUESTS_MIN = bw(MAX_API_REQUESTS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_TRANSFER_MIN = bw(MAX_TRANSFER_CONNECTIONS_PER_MINUTE, Duration.ofMinutes(1));
    private static final Bandwidth BW_VERIFY_MIN = bw(MAX_VERIFY_REQUESTS_PER_MINUTE, Duration.ofMinutes(1));

    // Caffeine cache for IP hash computation (replaces synchronized LinkedHashMap)
    private final Cache<String, String> ipHashCache = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterAccess(Duration.ofHours(1))
            .build();

    // Caffeine-backed Bucket caches — auto-expire unused entries, no manual cleanup needed
    private final Cache<String, Bucket> uploadBuckets = bucketCache(Duration.ofHours(2));
    private final Cache<String, Bucket> downloadBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> chunkBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> fileInfoBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> fileDownloadBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> apiSnippetBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> apiUploadBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> apiRequestBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> transferBuckets = bucketCache(Duration.ofMinutes(5));
    private final Cache<String, Bucket> verifyBuckets = bucketCache(Duration.ofMinutes(5));

    @PostConstruct
    public void init() {
        hmac = Hmac.fromBase64OrRandom(configuredHmacSecret, "RATE_LIMITER_HMAC_SECRET");
    }

    public boolean isUploadAllowed(String ip) {
        return consume(uploadBuckets, hashIp(ip), "upload", BW_UPLOADS_MIN, BW_UPLOADS_HOUR);
    }

    public boolean isDownloadAllowed(String ip) {
        return consume(downloadBuckets, hashIp(ip), "download", BW_DOWNLOADS_MIN);
    }

    public boolean isChunkUploadAllowed(String ip) {
        return consume(chunkBuckets, hashIp(ip), "chunk-upload", BW_CHUNKS_MIN);
    }

    public boolean isFileInfoAllowed(String ip) {
        return consume(fileInfoBuckets, hashIp(ip), "file-info", BW_FILE_INFO_MIN);
    }

    public boolean isFileDownloadAllowed(String fileId) {
        return consume(fileDownloadBuckets, fileId, "file-download", BW_FILE_DL_MIN);
    }

    public boolean isApiSnippetAllowed(String ip) {
        return consume(apiSnippetBuckets, hashIp(ip), "api-snippet", BW_API_SNIPPETS_MIN);
    }

    public int getRemainingApiSnippets(String ip) {
        return (int) resolveBucket(apiSnippetBuckets, hashIp(ip), BW_API_SNIPPETS_MIN).getAvailableTokens();
    }

    public boolean isApiUploadAllowed(String ip) {
        return consume(apiUploadBuckets, hashIp(ip), "api-upload", BW_API_UPLOADS_MIN);
    }

    public int getRemainingApiUploads(String ip) {
        return (int) resolveBucket(apiUploadBuckets, hashIp(ip), BW_API_UPLOADS_MIN).getAvailableTokens();
    }

    public boolean allowApiRequest(String ip) {
        return consume(apiRequestBuckets, hashIp(ip), "api-request", BW_API_REQUESTS_MIN);
    }

    public boolean isTransferAllowed(String ip) {
        return consume(transferBuckets, hashIp(ip), "transfer", BW_TRANSFER_MIN);
    }

    /**
     * The verification pages and their API (crypto badge, transparency log). One lookup on
     * /verify makes two requests and the log tab three, so this is more generous than the
     * file-info limit while still bounding what are plain database reads for anyone.
     */
    public boolean isVerifyAllowed(String ip) {
        return consume(verifyBuckets, hashIp(ip), "verify", BW_VERIFY_MIN);
    }

    // --- internal helpers ---

    private static Bandwidth bw(long capacity, Duration period) {
        return Bandwidth.builder()
                .capacity(capacity)
                .refillGreedy(capacity, period)
                .build();
    }

    private static Cache<String, Bucket> bucketCache(Duration expiry) {
        return Caffeine.newBuilder()
                .maximumSize(50_000)
                .expireAfterAccess(expiry)
                .build();
    }

    /**
     * Takes a token and records the rejection when there is none left.
     *
     * <p>Every public limiter goes through here so that a throttled request is counted
     * exactly once, with the bucket that rejected it as the dimension. The key stays
     * out of the event: it is either an IP hash or a file id, and neither belongs in
     * a table kept for statistics.
     */
    private boolean consume(Cache<String, Bucket> cache, String key, String bucket, Bandwidth... limits) {
        boolean allowed = resolveBucket(cache, key, limits).tryConsume(1);
        if (!allowed) {
            analyticsService.record(AnalyticsEventType.RATE_LIMITED, bucket);
            ClientSignals.mark(ClientSignals.Signal.RATE_LIMITED);
        }
        return allowed;
    }

    private Bucket resolveBucket(Cache<String, Bucket> cache, String key, Bandwidth... limits) {
        return cache.get(key, k -> {
            var builder = Bucket.builder();
            for (Bandwidth limit : limits) {
                builder.addLimit(limit);
            }
            return builder.build();
        });
    }

    /**
     * Hashes an IP address using HMAC-SHA256 with a secret key for zero-knowledge storage.
     * Results are cached in Caffeine to avoid repeated computation.
     */
    public String hashIp(String ip) {
        return ipHashCache.get(ip, hmac::hex);
    }
}
