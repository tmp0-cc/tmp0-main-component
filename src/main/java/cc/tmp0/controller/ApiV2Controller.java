package cc.tmp0.controller;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.dto.FileInfoResponse;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.ChunkUploadService;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.util.Map;

/**
 * API v2 Controller - Developer & Automation Supremacy
 *
 * Features:
 * - The upload API itself is in ApiUploadController
 * - Streaming API endpoints
 * - Enhanced metadata and status endpoints
 */
@RestController
@RequestMapping("/api/v2")
@RequiredArgsConstructor
@Slf4j
public class ApiV2Controller {

    private final FileStorageService fileStorageService;
    private final StorageConfig storageConfig;
    private final RateLimiterService rateLimiterService;
    private final ChunkUploadService chunkUploadService;

    // Cached config response — all values are derived from static config, built once on first access
    private volatile Map<String, Object> cachedConfig;

    /**
     * Get file metadata.
     *
     * GET /api/v2/files/{fileId}
     */
    @GetMapping("/files/{fileId}")
    public ResponseEntity<Map<String, Object>> getFileInfo(
            @PathVariable String fileId,
            HttpServletRequest httpRequest) {

        String clientIp = IpUtils.getClientIp(httpRequest);
        if (!rateLimiterService.isFileInfoAllowed(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(Map.of(
                    "success", false,
                    "error", "Too many requests. Please wait."
            ));
        }

        if (!SecureTokenUtil.isValidAlphanumericId(fileId, 12)) {
            return ResponseEntity.status(404).body(Map.of(
                    "success", false,
                    "error", "File not found"
            ));
        }

        FileInfoResponse info = fileStorageService.getFileInfo(fileId);

        if (!info.isAvailable()) {
            return ResponseEntity.status(404).body(Map.of(
                    "success", false,
                    "error", info.getMessage()
            ));
        }

        return ResponseEntity.ok(Map.ofEntries(
                Map.entry("success", true),
                Map.entry("fileId", fileId),
                Map.entry("fileName", info.getFileName() != null ? info.getFileName() : ""),
                Map.entry("fileSize", info.getFileSize()),
                Map.entry("contentType", info.getContentType() != null ? info.getContentType() : ""),
                Map.entry("note", info.getNote() != null ? info.getNote() : ""),
                Map.entry("clientEncrypted", info.isClientEncrypted()),
                Map.entry("burnAfterReading", info.isBurnAfterReading()),
                Map.entry("expiresAt", info.getExpiresAt() != null ? info.getExpiresAt().toString() : ""),
                Map.entry("downloadCount", info.getDownloadCount()),
                Map.entry("maxDownloads", info.getMaxDownloads() != null ? info.getMaxDownloads() : 0),
                Map.entry("viewCount", info.getViewCount()),
                Map.entry("scanStatus", info.getScanStatus() != null ? info.getScanStatus() : ""),
                Map.entry("scanResult", info.getScanResult() != null ? info.getScanResult() : ""),
                Map.entry("fileHash", info.getFileHash() != null ? info.getFileHash() : ""),
                Map.entry("signed", info.isSigned()),
                Map.entry("signatureVerified", info.isSignatureVerified()),
                Map.entry("senderPublicKey", info.getSenderPublicKey() != null ? info.getSenderPublicKey() : ""),
                Map.entry("senderFingerprint", info.getSenderFingerprint() != null ? info.getSenderFingerprint() : ""),
                Map.entry("isolated", info.isIsolated()),
                Map.entry("executable", info.isExecutable()),
                Map.entry("detectedMimeType", info.getDetectedMimeType() != null ? info.getDetectedMimeType() : ""),
                Map.entry("mimeTypeMismatch", info.isMimeTypeMismatch()),
                Map.entry("riskLevel", info.getRiskLevel() != null ? info.getRiskLevel() : ""),
                Map.entry("privacyLevel", calculatePrivacyLevel(info))
        ));
    }

    /**
     * Get API v2 capabilities and configuration.
     *
     * GET /api/v2/config
     */
    @GetMapping("/config")
    public ResponseEntity<Map<String, Object>> getConfig(HttpServletRequest httpRequest) {
        String clientIp = IpUtils.getClientIp(httpRequest);
        if (!rateLimiterService.allowApiRequest(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(Map.of(
                    "success", false,
                    "error", "Too many requests. Please wait."
            ));
        }

        Map<String, Object> config = cachedConfig;
        if (config == null) {
            config = buildConfig();
            cachedConfig = config;
        }
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofHours(1)).cachePublic())
                .body(config);
    }

    private Map<String, Object> buildConfig() {
        var builder = new java.util.LinkedHashMap<String, Object>(8);
        builder.put("version", "2.0");
        builder.put("maxFileSize", storageConfig.getMaxFileSizeBytes());
        builder.put("maxFileSizeHuman", storageConfig.getMaxFileSizeHuman());
        builder.put("features", Map.of(
                "streamingApi", true,
                "chunkedUploads", storageConfig.getChunked().isEnabled(),
                "clientEncryption", true,
                "identitylessReputation", true,
                "smartFilePolicies", true
        ));
        if (storageConfig.getChunked().isEnabled()) {
            // Read the effective values off the service, not the raw config, so what we
            // advertise here is exactly what /api/upload/chunk will accept. The web page reads these.
            builder.put("chunkedUpload", Map.of(
                    "chunkSize", chunkUploadService.getChunkSize(),
                    "maxChunks", chunkUploadService.getMaxChunks(),
                    "parallelUploads", storageConfig.getChunked().getParallelUploads(),
                    "sessionTimeout", storageConfig.getChunked().getSessionTimeoutMinutes()
            ));
        }
        // What the upload API (ApiUploadController) takes
        builder.put("apiUpload", Map.of(
                "singleRequestMaxSize", chunkUploadService.getApiChunkSize(),
                "chunkSize", chunkUploadService.getApiChunkSize(),
                "sessionTimeout", storageConfig.getChunked().getSessionTimeoutMinutes()
        ));
        builder.put("storageTimes", new String[]{"1h", "6h", "12h", "1d", "3d", "7d", "14d", "30d"});
        builder.put("endpoints", Map.of(
                "upload", "POST /api/v2/upload (up to singleRequestMaxSize)",
                "chunkedUpload", "POST /api/v2/upload/init, then /api/v2/upload/chunk for each chunk, then /api/v2/upload/complete",
                "fileInfo", "GET /api/v2/files/{fileId}",
                "download", "POST /api/file/{fileId}/download",
                "signedDownload", "POST /api/v1/signed/generate, then GET the returned URL",
                "events", "GET /api/v2/events/{fileId}"
        ));
        return java.util.Collections.unmodifiableMap(builder);
    }

    /**
     * Calculate privacy level based on file settings.
     */
    private String calculatePrivacyLevel(FileInfoResponse info) {
        int score = 0;

        // Base encryption
        if (info.isClientEncrypted()) score += 3;

        // Burn after reading
        if (info.isBurnAfterReading()) score += 2;

        // Signed upload
        if (info.isSigned() && info.isSignatureVerified()) score += 1;

        // Download limits
        if (info.getMaxDownloads() != null && info.getMaxDownloads() <= 1) score += 1;

        if (score >= 5) return "maximum";
        if (score >= 3) return "high";
        if (score >= 1) return "standard";
        return "basic";
    }
}
