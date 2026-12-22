package cc.tmp0.controller;

import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.CryptoManifestService;
import cc.tmp0.service.FileDownloadException;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.service.SignedUrlService;
import cc.tmp0.service.TransparencyLogService;
import cc.tmp0.util.DownloadHeaders;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import cc.tmp0.util.StreamedFile;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.Resource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Crypto API Controller
 *
 * Public API endpoints for:
 * - Crypto manifest (service-wide encryption info)
 * - File crypto badges (per-file encryption info)
 * - Transparency log (Certificate Transparency style)
 * - Signed URLs (HMAC-SHA256)
 *
 * All endpoints are public and expose no private data. Everything that looks something up is
 * rate limited per client and checks the shape of an id before it reaches the database: these
 * routes used to answer "is there a file with this id" as fast and as often as anyone asked,
 * next to a file-info route that goes to some length not to.
 */
@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
@Slf4j
public class CryptoApiController {

    private static final Pattern LOG_ID = Pattern.compile("[0-9a-fA-F-]{36}");

    private final CryptoManifestService cryptoManifestService;
    private final TransparencyLogService transparencyLogService;
    private final SignedUrlService signedUrlService;
    private final FileStorageService fileStorageService;
    private final RateLimiterService rateLimiterService;

    private boolean overLimit(HttpServletRequest request) {
        return !rateLimiterService.isVerifyAllowed(IpUtils.getClientIp(request));
    }

    private static <T> ResponseEntity<T> tooManyRequests() {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).header(HttpHeaders.RETRY_AFTER, "60").build();
    }

    private static boolean isFileId(String fileId) {
        return SecureTokenUtil.isValidAlphanumericId(fileId, 12);
    }

    // ==================== CRYPTO MANIFEST ====================

    /**
     * Get global crypto manifest
     * Public information about encryption used by the service
     */
    @GetMapping("/crypto/manifest")
    public ResponseEntity<Map<String, Object>> getGlobalManifest() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofHours(1)).cachePublic())
                .body(cryptoManifestService.getGlobalManifest());
    }

    /**
     * Get crypto badge for a specific file
     */
    @GetMapping("/crypto/manifest/{fileId}")
    public ResponseEntity<Map<String, Object>> getFileCryptoBadge(@PathVariable String fileId,
                                                                  HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }
        if (!isFileId(fileId)) {
            return ResponseEntity.notFound().build();
        }
        Optional<Map<String, Object>> badge = cryptoManifestService.getFileCryptoBadge(fileId);

        if (badge.isEmpty()) {
            return ResponseEntity.notFound().build();
        }

        return ResponseEntity.ok(badge.get());
    }

    /**
     * Verify a crypto badge hash
     */
    @PostMapping("/crypto/verify-badge")
    public ResponseEntity<Map<String, Object>> verifyCryptoBadge(@RequestBody Map<String, Object> body,
                                                                 HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }
        if (!(body.get("fileId") instanceof String fileId) || !(body.get("badgeHash") instanceof String badgeHash)) {
            return ResponseEntity.badRequest().body(Map.of(
                    "valid", false,
                    "error", "Missing fileId or badgeHash"
            ));
        }

        boolean valid = isFileId(fileId) && badgeHash.length() <= 128
                && cryptoManifestService.verifyCryptoBadge(fileId, badgeHash);

        return ResponseEntity.ok(Map.of(
                "valid", valid,
                "fileId", isFileId(fileId) ? fileId : "",
                "message", valid ? "Badge verified successfully" : "Badge verification failed"
        ));
    }

    // ==================== TRANSPARENCY LOG ====================

    /**
     * Get transparency log entry for a file
     */
    @GetMapping("/transparency/log/{fileId}")
    public ResponseEntity<Object> getTransparencyLog(@PathVariable String fileId, HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }
        if (!isFileId(fileId)) {
            return ResponseEntity.notFound().build();
        }
        // The latest entry and a count. This used to load every entry of the file to get at
        // those two, and a file gains an entry with each download.
        var latestEntry = transparencyLogService.getLatestEntryForFile(fileId);
        if (latestEntry.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        var latest = latestEntry.get();

        return ResponseEntity.ok(Map.ofEntries(
                Map.entry("logId", latest.getLogId()),
                Map.entry("fileId", fileId),
                Map.entry("operationType", latest.getOperationType()),
                Map.entry("timestamp", latest.getTimestampAsInstant().toString()),
                Map.entry("contentHash", latest.getContentHash()),
                Map.entry("merkleRoot", latest.getMerkleRoot()),
                Map.entry("entryHash", latest.getEntryHash()),
                Map.entry("signature", latest.getSignature()),
                Map.entry("treeSize", latest.getTreeSize()),
                Map.entry("totalEntries", transparencyLogService.countEntriesForFile(fileId)),
                Map.entry("protocolVersion", latest.getProtocolVersion())
        ));
    }

    /**
     * Verify file in transparency log
     */
    @GetMapping("/transparency/verify/{fileId}")
    public ResponseEntity<Map<String, Object>> verifyTransparency(@PathVariable String fileId,
                                                                  HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }
        if (!isFileId(fileId)) {
            return ResponseEntity.ok(Map.of(
                    "valid", false,
                    "message", "No transparency log entry found for file"
            ));
        }
        var result = transparencyLogService.verifyFile(fileId);

        if (result.entry() != null) {
            return ResponseEntity.ok(Map.of(
                    "valid", result.valid(),
                    "message", result.message(),
                    "fileId", fileId,
                    "logId", result.entry().getLogId(),
                    "merkleRoot", result.entry().getMerkleRoot(),
                    "timestamp", result.entry().getTimestampAsInstant().toString(),
                    "signature", result.entry().getSignature()
            ));
        }

        return ResponseEntity.ok(Map.of(
                "valid", result.valid(),
                "message", result.message(),
                "fileId", fileId
        ));
    }

    /**
     * Verify a specific log entry
     */
    @GetMapping("/transparency/verify/entry/{logId}")
    public ResponseEntity<Map<String, Object>> verifyLogEntry(@PathVariable String logId, HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }
        if (!LOG_ID.matcher(logId).matches()) {
            return ResponseEntity.ok(Map.of(
                    "valid", false,
                    "message", "Entry not found"
            ));
        }
        var result = transparencyLogService.verifyEntry(logId);

        if (result.entry() != null) {
            return ResponseEntity.ok(Map.of(
                    "valid", result.valid(),
                    "message", result.message(),
                    "logId", logId,
                    "entryHash", result.entry().getEntryHash(),
                    "merkleRoot", result.entry().getMerkleRoot(),
                    "previousHash", result.entry().getPreviousHash()
            ));
        }

        return ResponseEntity.ok(Map.of(
                "valid", result.valid(),
                "message", result.message(),
                "logId", logId
        ));
    }

    /**
     * Get signed tree head (current state of the log)
     */
    @GetMapping("/transparency/sth")
    public ResponseEntity<Object> getSignedTreeHead() {
        var sth = transparencyLogService.getSignedTreeHead();

        return ResponseEntity.ok(Map.of(
                "treeSize", sth.treeSize(),
                "timestamp", sth.timestamp(),
                "merkleRoot", sth.merkleRoot(),
                "signature", sth.signature(),
                "timestampFormatted", java.time.Instant.ofEpochMilli(sth.timestamp()).toString()
        ));
    }

    /**
     * Get public log (recent entries - hashes only, no private data)
     */
    @GetMapping("/transparency/public-log")
    public ResponseEntity<Object> getPublicLog(
            @RequestParam(defaultValue = "50") int limit, HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }

        if (limit <= 0) limit = 50; // Reject negative/zero, use default
        limit = Math.min(limit, 100); // Cap at 100
        List<TransparencyLogService.PublicLogEntry> entries = transparencyLogService.getPublicLog(limit);

        return ResponseEntity.ok(Map.of(
                "entries", entries,
                "count", entries.size(),
                "note", "Only cryptographic hashes are logged - no file content or personal data"
        ));
    }

    /**
     * Get transparency log statistics
     */
    @GetMapping("/transparency/stats")
    public ResponseEntity<Object> getTransparencyStats(HttpServletRequest request) {
        if (overLimit(request)) {
            return tooManyRequests();
        }
        Map<String, Long> stats = transparencyLogService.getStatistics();

        long total = 0;
        for (Long count : stats.values()) total += count;

        var sth = transparencyLogService.getSignedTreeHead();

        return ResponseEntity.ok(Map.of(
                "operations", stats,
                "total", total,
                "treeSize", sth.treeSize(),
                "currentMerkleRoot", sth.merkleRoot()
        ));
    }

    // ==================== SIGNED URLS ====================

    /**
     * Generate a signed download URL
     */
    @PostMapping("/signed/generate")
    public ResponseEntity<Map<String, Object>> generateSignedUrl(
            @RequestBody Map<String, Object> request,
            HttpServletRequest httpRequest) {

        // Rate limit
        String clientIp = IpUtils.getClientIp(httpRequest);
        if (!rateLimiterService.allowApiRequest(clientIp)) {
            return ResponseEntity.status(429).body(Map.of(
                    "error", "Rate limit exceeded",
                    "message", "Please try again later"
            ));
        }

        if (!(request.get("fileId") instanceof String fileId) || !isFileId(fileId)) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "Missing or invalid fileId"
            ));
        }
        Object ttlValue = request.get("ttl");
        if (ttlValue != null && !(ttlValue instanceof Number)) {
            return ResponseEntity.badRequest().body(Map.of("error", "ttl must be a number of seconds"));
        }
        Integer ttl = ttlValue == null ? null : (int) Math.max(Integer.MIN_VALUE,
                Math.min(Integer.MAX_VALUE, ((Number) ttlValue).longValue()));
        // true, false or absent. "true" in quotes or a 1 used to count as false, and the caller
        // got an unrestricted link with a 200, believing it was restricted.
        Object ipBindingValue = request.get("ipBinding");
        Object oneTimeUseValue = request.get("oneTimeUse");
        if ((ipBindingValue != null && !(ipBindingValue instanceof Boolean))
                || (oneTimeUseValue != null && !(oneTimeUseValue instanceof Boolean))) {
            return ResponseEntity.badRequest().body(Map.of("error", "ipBinding and oneTimeUse must be true or false"));
        }
        boolean ipBinding = Boolean.TRUE.equals(ipBindingValue);
        boolean oneTimeUse = Boolean.TRUE.equals(oneTimeUseValue);

        // Verify file exists
        var fileInfo = fileStorageService.getFileInfo(fileId);
        if (!fileInfo.isAvailable()) {
            return ResponseEntity.notFound().build();
        }

        String signedUrl;
        try {
            String baseUrl = ServletUriComponentsBuilder.fromRequestUri(httpRequest)
                    .replacePath(null).replaceQuery(null).build().toUriString();
            signedUrl = signedUrlService.generateSignedDownloadUrl(
                    baseUrl, fileId, ttl, ipBinding ? clientIp : null, oneTimeUse);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }

        return ResponseEntity.ok(Map.of(
                "signedUrl", signedUrl,
                "fileId", fileId,
                "expiresIn", signedUrlService.effectiveTtl(ttl),
                "ipBound", ipBinding,
                "oneTimeUse", oneTimeUse
        ));
    }

    /**
     * Download file via signed URL
     */
    @GetMapping("/signed/download/{fileId}")
    public ResponseEntity<StreamedFile> downloadViaSigned(
            @PathVariable String fileId,
            @RequestParam String sig,
            @RequestParam long exp,
            @RequestParam String nonce,
            @RequestParam(required = false) String ipb,
            @RequestParam(required = false) String otu,
            HttpServletRequest request) {

        String clientIp = IpUtils.getClientIp(request);
        boolean ipBound = "1".equals(ipb);
        boolean oneTimeUse = "1".equals(otu);

        var result = signedUrlService.verifySignedUrl(fileId, sig, exp, nonce, clientIp, ipBound, oneTimeUse);

        if (!result.valid()) {
            log.warn("Invalid signed URL attempt: {}", result.message());
            return ResponseEntity.status(403).build();
        }

        // A signed link is a download like any other: the same limits per client and per file.
        // Without them one link fetched in a loop decrypted the file as often as asked.
        if (!rateLimiterService.isDownloadAllowed(clientIp) || !rateLimiterService.isFileDownloadAllowed(fileId)) {
            return tooManyRequests();
        }

        if (oneTimeUse) {
            try {
                if (!signedUrlService.claimOneTimeUse(nonce, exp)) {
                    return ResponseEntity.status(HttpStatus.GONE).build();
                }
            } catch (SignedUrlService.OneTimeLinksUnavailableException e) {
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                        .header(HttpHeaders.RETRY_AFTER, "300").build();
            }
        }

        boolean served = false;
        try {
            var meta = fileStorageService.getDownloadMetadata(fileId);
            StreamedFile content = fileStorageService.downloadFile(fileId, null).endWithRequest();
            served = true;

            return DownloadHeaders.attachment(meta.originalFileName(), meta.contentType(), meta.fileSize())
                    .body(content);

        } catch (FileDownloadException.ScanNotFinishedException e) {
            return ResponseEntity.status(409)
                    .header(HttpHeaders.RETRY_AFTER, String.valueOf(e.getRetryAfterSeconds()))
                    .build();

        } catch (FileDownloadException e) {
            // Gone, expired, password-protected, blocked: nothing a signed link can get at
            return ResponseEntity.notFound().build();

        } catch (Exception e) {
            log.error("Signed download failed for {}: {}", fileId, e.getMessage());
            return ResponseEntity.notFound().build();

        } finally {
            if (oneTimeUse && !served) {
                // The link was not used up by a download that did not happen
                signedUrlService.releaseOneTimeUse(nonce);
            }
        }
    }

    /**
     * Asking about a link must not use it up. Without a handler of its own, HEAD is answered
     * by the GET handler above, body thrown away: the download was counted, a one-time link
     * was spent and a burn-after-reading file destroyed, all for a link checker or a chat
     * client looking at the address.
     */
    @RequestMapping(value = "/signed/download/{fileId}", method = RequestMethod.HEAD)
    public ResponseEntity<Void> headViaSigned(
            @PathVariable String fileId,
            @RequestParam String sig,
            @RequestParam long exp,
            @RequestParam String nonce,
            @RequestParam(required = false) String ipb,
            @RequestParam(required = false) String otu,
            HttpServletRequest request) {

        String clientIp = IpUtils.getClientIp(request);
        boolean oneTimeUse = "1".equals(otu);
        if (!signedUrlService.verifySignedUrl(fileId, sig, exp, nonce, clientIp, "1".equals(ipb), oneTimeUse).valid()) {
            return ResponseEntity.status(403).build();
        }
        if (!rateLimiterService.isFileInfoAllowed(clientIp)) {
            return ResponseEntity.status(429).header(HttpHeaders.RETRY_AFTER, "60").build();
        }
        if (oneTimeUse && signedUrlService.isRedeemed(nonce)) {
            return ResponseEntity.status(HttpStatus.GONE).build();
        }
        var info = fileStorageService.getFileInfo(fileId);
        if (!info.isAvailable() || info.isPasswordRequired()) {
            return ResponseEntity.notFound().build();
        }
        long size = info.getFileSize() != null ? info.getFileSize() : 0;
        return DownloadHeaders.attachment(info.getFileName(), info.getContentType(), size).build();
    }

    /**
     * Verify a signed URL without downloading
     */
    @PostMapping("/signed/verify")
    public ResponseEntity<Map<String, Object>> verifySignedUrl(@RequestBody Map<String, Object> request,
                                                              HttpServletRequest httpRequest) {
        if (overLimit(httpRequest)) {
            return tooManyRequests();
        }
        if (!(request.get("url") instanceof String url) || url.isEmpty() || url.length() > 2000) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", "Missing url"
            ));
        }

        var components = signedUrlService.parseSignedUrl(url);

        if (components.isEmpty()) {
            return ResponseEntity.ok(Map.of(
                    "valid", false,
                    "message", "Invalid URL format"
            ));
        }

        var parsed = components.get();
        // A link bound to an address verifies only for that address, so this is checked as
        // the caller: "valid" means valid for whoever is asking
        var result = signedUrlService.verifySignedUrl(parsed.fileId(), parsed.signature(), parsed.expiration(),
                parsed.nonce(), IpUtils.getClientIp(httpRequest), parsed.ipBound(), parsed.oneTimeUse());

        Map<String, Object> response = new HashMap<>();
        response.put("valid", result.valid());
        response.put("message", result.message());
        if (result.metadata() != null) {
            response.putAll(result.metadata());
            if (parsed.oneTimeUse()) {
                response.put("alreadyUsed", signedUrlService.isRedeemed(parsed.nonce()));
            }
        }
        return ResponseEntity.ok(response);
    }

    // ==================== CLI DOWNLOADS ====================

    /**
     * Download CLI script (tmp0.js)
     */
    @GetMapping("/cli/tmp0.js")
    public ResponseEntity<Resource> downloadCliScript() {
        try {
            Resource resource = new org.springframework.core.io.ClassPathResource("cli/tmp0.js");
            if (!resource.exists()) {
                return ResponseEntity.notFound().build();
            }
            return ResponseEntity.ok()
                    .contentType(MediaType.parseMediaType("application/javascript"))
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"tmp0.js\"")
                    .body(resource);
        } catch (Exception e) {
            log.error("Failed to serve CLI script: {}", e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }

    /**
     * Download CLI package.json
     */
    @GetMapping("/cli/package.json")
    public ResponseEntity<Resource> downloadCliPackageJson() {
        try {
            Resource resource = new org.springframework.core.io.ClassPathResource("cli/package.json");
            if (!resource.exists()) {
                return ResponseEntity.notFound().build();
            }
            return ResponseEntity.ok()
                    .contentType(MediaType.APPLICATION_JSON)
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"package.json\"")
                    .body(resource);
        } catch (Exception e) {
            log.error("Failed to serve CLI package.json: {}", e.getMessage());
            return ResponseEntity.notFound().build();
        }
    }

    // ==================== API DOCUMENTATION ====================

    /**
     * Get API documentation for all crypto endpoints
     */
    @GetMapping(value = "/crypto/docs")
    public ResponseEntity<Map<String, Object>> getCryptoDocs() {
        Map<String, Object> docs = Map.of(
                "version", "1.0",
                "baseUrl", "/api/v1",
                "cryptoManifest", Map.of(
                        "GET /crypto/manifest", Map.of(
                                "description", "Get global crypto manifest with all encryption parameters",
                                "authentication", "None required",
                                "rateLimit", "No limit"
                        ),
                        "GET /crypto/manifest/{fileId}", Map.of(
                                "description", "Get crypto badge for a specific file",
                                "authentication", "None required",
                                "parameters", Map.of("fileId", "The file ID")
                        ),
                        "POST /crypto/verify-badge", Map.of(
                                "description", "Verify a crypto badge hash",
                                "body", Map.of("fileId", "string", "badgeHash", "string")
                        )
                ),
                "transparencyLog", Map.of(
                        "GET /transparency/log/{fileId}", Map.of(
                                "description", "Get transparency log entry for a file",
                                "returns", "Latest log entry with Merkle proof"
                        ),
                        "GET /transparency/verify/{fileId}", Map.of(
                                "description", "Verify file integrity in transparency log",
                                "returns", "Verification result with signature validation"
                        ),
                        "GET /transparency/sth", Map.of(
                                "description", "Get Signed Tree Head (current log state)",
                                "returns", "Tree size, Merkle root, timestamp, signature"
                        ),
                        "GET /transparency/public-log", Map.of(
                                "description", "Get recent public log entries (hashes only)",
                                "parameters", Map.of("limit", "Number of entries (max 100)")
                        ),
                        "GET /transparency/stats", Map.of(
                                "description", "Get transparency log statistics"
                        )
                ),
                "signedUrls", Map.of(
                        "POST /signed/generate", Map.of(
                                "description", "Generate a signed download URL",
                                "body", Map.of(
                                        "fileId", "string (required)",
                                        "ttl", "number (seconds, default 3600, at most " + SignedUrlService.MAX_TTL_SECONDS + ")",
                                        "ipBinding", "boolean (bind URL to client IP)",
                                        "oneTimeUse", "boolean (URL can only be used once)"
                                ),
                                "rateLimit", "Standard API rate limit"
                        ),
                        "GET /signed/download/{fileId}", Map.of(
                                "description", "Download file using signed URL",
                                "parameters", Map.of(
                                        "sig", "HMAC-SHA256 signature",
                                        "exp", "Expiration timestamp",
                                        "nonce", "Unique nonce",
                                        "ipb", "1 if the URL is bound to the address it was generated from",
                                        "otu", "1 if the URL can be used once"
                                )
                        ),
                        "POST /signed/verify", Map.of(
                                "description", "Verify a signed URL without downloading",
                                "body", Map.of("url", "The signed URL to verify")
                        )
                ),
                "securityNotes", Map.of(
                        "transparency", "Only cryptographic hashes are logged - no file content or personal data is ever stored in the transparency log",
                        "signedUrls", "HMAC-SHA256 signatures ensure URLs cannot be forged or modified",
                        "zeroKnowledge", "All endpoints maintain zero-knowledge principles - no private data is exposed",
                        "rateLimits", "Lookups are limited to 60 per minute per client"
                )
        );

        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofDays(1)).cachePublic())
                .body(docs);
    }
}
