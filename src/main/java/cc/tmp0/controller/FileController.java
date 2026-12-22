package cc.tmp0.controller;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.config.UploadAdmissionInterceptor;
import cc.tmp0.dto.FileInfoResponse;
import cc.tmp0.dto.UploadRequest;
import cc.tmp0.dto.UploadResponse;
import cc.tmp0.service.FileDownloadException;
import cc.tmp0.util.DownloadHeaders;
import cc.tmp0.util.InputSanitizer;
import cc.tmp0.security.BruteForceProtectionService;
import cc.tmp0.security.CsrfTokenService;
import cc.tmp0.security.DeleteBruteForceService;
import cc.tmp0.security.DownloadBruteForceService;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.ChunkUploadService;
import cc.tmp0.service.FileStorageService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.multipart.MultipartFile;
import lombok.extern.slf4j.Slf4j;

import cc.tmp0.security.DiscordIdHasher;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import cc.tmp0.util.StreamedFile;
import java.security.Principal;
import java.util.Map;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
@Slf4j
public class FileController {

    private final FileStorageService fileStorageService;
    private final RateLimiterService rateLimiterService;
    private final CsrfTokenService csrfTokenService;
    private final BruteForceProtectionService bruteForceProtectionService;
    private final DeleteBruteForceService deleteBruteForceService;
    private final DownloadBruteForceService downloadBruteForceService;
    private final ChunkUploadService chunkUploadService;
    private final DiscordIdHasher discordIdHasher;
    private final StorageConfig storageConfig;

    @GetMapping("/csrf-token")
    public ResponseEntity<?> getCsrfToken(Principal principal) {
        String token = csrfTokenService.generateToken(principal);
        return ResponseEntity.ok()
                // Made for one visitor and one use; nothing in between may keep it
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(Map.of("token", token));
    }

    @PostMapping("/upload")
    public ResponseEntity<UploadResponse> uploadFile(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "password", required = false) String password,
            @RequestParam(value = "maxDownloads", required = false) Integer maxDownloads,
            @RequestParam(value = "storageTime", required = false) String storageTime,
            @RequestParam(value = "note", required = false) String note,
            @RequestParam(value = "csrfToken", required = false) String csrfToken,
            @RequestParam(value = "clientEncrypted", required = false) Boolean clientEncrypted,
            @RequestParam(value = "zeroKnowledge", required = false) Boolean zeroKnowledge,
            @RequestParam(value = "burnAfterReading", required = false) Boolean burnAfterReading,
            HttpServletRequest request,
            Principal principal) {

        // CSRF validation
        if (!csrfTokenService.validateToken(csrfToken, principal)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(new UploadResponse(false, "Invalid security token. Please refresh the page.", null, null));
        }

        String clientIp = IpUtils.getClientIp(request);

        // Rate limiting check; UploadAdmissionInterceptor has usually done it before the body arrived
        if (!UploadAdmissionInterceptor.counted(request) && !rateLimiterService.isUploadAllowed(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(new UploadResponse(false, "Too many uploads. Please wait before trying again.", null, null));
        }

        // Sanitize note (prevent XSS)
        String sanitizedNote = InputSanitizer.sanitizeInput(note);

        // Validate maxDownloads if provided
        if (maxDownloads != null && maxDownloads <= 0) {
            return ResponseEntity.badRequest()
                    .body(new UploadResponse(false, "Invalid max downloads value", null, null));
        }

        UploadRequest uploadRequest = UploadRequest.of(
                password, maxDownloads, storageTime, sanitizedNote,
                clientEncrypted, zeroKnowledge, burnAfterReading,
                discordIdHasher.getHashedDiscordId(principal),
                rateLimiterService.hashIp(clientIp).substring(0, 10));

        UploadResponse response = fileStorageService.uploadFile(file, uploadRequest);

        if (response.isSuccess()) {
            return ResponseEntity.ok(response);
        } else {
            return ResponseEntity.badRequest().body(response);
        }
    }

    // Minimum response time in ms to prevent timing attacks
    // All responses for file info/download will take at least this long
    // This prevents attackers from distinguishing between "file not found" and "exists"
    private static final long MIN_RESPONSE_TIME_MS = 200;

    private static final String PREVIEW_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; sandbox";

    @GetMapping("/file/{fileId}/info")
    public ResponseEntity<?> getFileInfo(
            @PathVariable String fileId,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();
        String clientIp = IpUtils.getClientIp(request);

        // Check if IP is blocked due to too many failed attempts
        if (downloadBruteForceService.isBlocked(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many failed attempts. Please try again later."));
        }

        // Rate limiting to prevent file ID enumeration
        if (!rateLimiterService.isFileInfoAllowed(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many requests. Please wait."));
        }

        // Basic validation of fileId format
        if (!isValidFileId(fileId)) {
            downloadBruteForceService.recordFailedAttempt(clientIp);
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().build();
        }

        FileInfoResponse info = fileStorageService.getFileInfo(fileId);

        // Track failed attempts for non-existent files (potential link guessing)
        if (!info.isAvailable()) {
            String message = info.getMessage();
            if (message != null && message.contains("not found")) {
                downloadBruteForceService.recordFailedAttempt(clientIp);
            }
        } else {
            // Successful access - clear failed attempts
            downloadBruteForceService.clearAttempts(clientIp);
        }

        // Add delay to all responses (even successful ones) to prevent timing leakage
        addConstantTimeDelay(startTime);
        return ResponseEntity.ok(info);
    }

    /**
     * Returns image preview for files that are NOT password protected.
     * Only supports: PNG, JPG, JPEG, GIF, WebP, SVG
     * Does NOT increment download counter.
     */
    @GetMapping("/file/{fileId}/preview")
    public ResponseEntity<?> getImagePreview(
            @PathVariable String fileId,
            HttpServletRequest request,
            WebRequest webRequest) {

        String clientIp = IpUtils.getClientIp(request);

        // Rate limiting to prevent abuse
        if (!rateLimiterService.isFileInfoAllowed(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
        }

        // Validate fileId format
        if (!isValidFileId(fileId)) {
            return ResponseEntity.badRequest().build();
        }

        // Get cached metadata for ETag and content type (single cache lookup, no DB query)
        var previewMeta = fileStorageService.getDownloadMetadata(fileId);
        String fileHash = previewMeta.fileHash();

        // ETag support — allows 304 Not Modified for repeated preview requests. Spring does the
        // comparing: a browser may send the tag as a weak one (W/"...") or as one of several,
        // which a comparison of the two strings took for a different tag.
        String etag = fileHash != null ? "\"" + fileHash.substring(0, 16) + "\"" : null;
        if (etag != null && webRequest.checkNotModified(etag)) {
            return null; // 304 and the tag are on the response
        }

        FileStorageService.PreviewContent preview = fileStorageService.getPreviewStream(fileId);

        if (preview == null) {
            return ResponseEntity.notFound().build();
        }

        var responseBuilder = ResponseEntity.ok()
                .contentType(MediaType.parseMediaType(preview.contentType()))
                .header("Cache-Control", "private, max-age=3600, must-revalidate")
                .header("X-Content-Type-Options", "nosniff")
                // Uploaded content on our own origin: opened directly (an SVG in particular)
                // it must not run script or reach the app. Browsers enforce this policy on
                // top of the site-wide one from SecurityHeadersFilter.
                .header("Content-Security-Policy", PREVIEW_CSP);

        if (etag != null) {
            responseBuilder.eTag(etag);
        }

        return responseBuilder.body(preview.content().endWithRequest());
    }

    @PostMapping("/file/{fileId}/download")
    public ResponseEntity<?> downloadFile(
            @PathVariable String fileId,
            @RequestParam(value = "password", required = false) String password,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();

        String clientIp = IpUtils.getClientIp(request);

        // Rate limiting for downloads
        if (!rateLimiterService.isDownloadAllowed(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many requests. Please wait."));
        }

        // Validate fileId format
        if (!isValidFileId(fileId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid file ID"));
        }

        // Per-file download rate limit (50/minute) - protects against brute force on E2E files
        if (!rateLimiterService.isFileDownloadAllowed(fileId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many download attempts for this file. Please wait."));
        }

        // A password guess takes one of the remaining attempts for as long as it is being
        // checked, so that guesses sent together cannot outnumber the attempts there are
        boolean guessing = password != null && !password.isEmpty();
        if (guessing && !bruteForceProtectionService.beginAttempt(fileId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many password attempts at the same time. Please try again."));
        }

        try {
            // Single DB query for metadata BEFORE download (burn-after-reading deletes the record during download)
            var meta = fileStorageService.getDownloadMetadata(fileId);

            StreamedFile content = fileStorageService.downloadFile(fileId, password).endWithRequest();

            // Successful download - clear brute force attempts (only for non-E2E files)
            // E2E files: decryption happens client-side, so we can't know if password was correct
            if (!meta.clientEncrypted()) {
                bruteForceProtectionService.clearAttempts(fileId);
            }

            return DownloadHeaders.attachment(meta.originalFileName(), meta.contentType(), meta.fileSize())
                    .body(content);

        } catch (FileDownloadException.InvalidPasswordException e) {
            addConstantTimeDelay(startTime);
            return handleInvalidPassword(fileId);

        } catch (FileDownloadException.PasswordRequiredException e) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));

        } catch (FileDownloadException.ScanNotFinishedException e) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .header(HttpHeaders.RETRY_AFTER, String.valueOf(e.getRetryAfterSeconds()))
                    .body(Map.of("error", e.getMessage()));

        } catch (FileDownloadException e) {
            // All other typed download errors (not found, expired, max downloads, virus, disk)
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));

        } catch (RuntimeException e) {
            addConstantTimeDelay(startTime);
            log.warn("Unexpected download error for file {}: {}", fileId, e.getMessage());
            return ResponseEntity.badRequest().body(Map.of("error", "Download failed"));
        } finally {
            if (guessing) {
                bruteForceProtectionService.endAttempt(fileId);
            }
        }
    }

    // There is deliberately no failure report for E2E files (the old /decrypt-failed). Their
    // password is checked in the browser, so the server cannot tell a real failed attempt from
    // a forged report: deleting after five reports let anyone with the link destroy the file,
    // while protecting nothing — whoever holds the ciphertext can guess offline without ever
    // reporting. Server-side passwords keep their self-destruct (handleInvalidPassword).

    /**
     * Redirect GET requests with token to the delete page.
     * This handles old delete links that point to /api/file/{id}?token=...
     */
    @GetMapping("/file/{fileId}")
    public ResponseEntity<?> redirectToDeletePage(
            @PathVariable String fileId,
            @RequestParam(value = "token", required = false) String token,
            HttpServletRequest request) {

        // If token is provided, redirect to delete page
        if (token != null && !token.isEmpty()) {
            if (!isValidFileId(fileId) || !isValidDeleteToken(token)) {
                return ResponseEntity.badRequest().build();
            }
            String redirectUrl = "/delete/" + fileId + "?token=" + token;
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header("Location", redirectUrl)
                    .build();
        }

        // No token - return file info (existing behavior for info endpoint)
        return getFileInfo(fileId, request);
    }

    @DeleteMapping("/file/{fileId}")
    public ResponseEntity<?> deleteFile(
            @PathVariable String fileId,
            @RequestParam("token") String token,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();

        // Validate fileId format
        if (!isValidFileId(fileId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid file ID"));
        }

        // Validate token format (32 chars alphanumeric)
        if (!isValidDeleteToken(token)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid token format"));
        }

        String clientIp = IpUtils.getClientIp(request);

        // Check if IP is blocked due to too many failed attempts
        if (deleteBruteForceService.isBlocked(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many failed attempts. Please try again later."));
        }

        // Attempt to delete with token
        boolean deleted = fileStorageService.deleteByToken(fileId, token);

        addConstantTimeDelay(startTime);

        if (deleted) {
            deleteBruteForceService.clearAttempts(clientIp);
            return ResponseEntity.ok(Map.of(
                    "success", true,
                    "message", "File deleted successfully"
            ));
        } else {
            // Record failed attempt
            boolean blocked = deleteBruteForceService.recordFailedAttempt(clientIp);

            if (blocked) {
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .body(Map.of("error", "Too many failed attempts. You have been temporarily blocked."));
            }

            int remaining = deleteBruteForceService.getRemainingAttempts(clientIp);
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of(
                            "error", "Invalid delete token or file not found",
                            "remainingAttempts", remaining
                    ));
        }
    }

    // ==================== Chunked Upload Endpoints ====================

    @PostMapping("/upload/init")
    public ResponseEntity<?> initChunkUpload(
            @RequestParam("fileName") String fileName,
            @RequestParam("totalSize") long totalSize,
            @RequestParam("totalChunks") int totalChunks,
            @RequestParam("csrfToken") String csrfToken,
            HttpServletRequest request,
            Principal principal) {

        // CSRF validation
        if (!csrfTokenService.validateToken(csrfToken, principal)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Invalid security token"));
        }

        String clientIp = IpUtils.getClientIp(request);

        // Rate limiting
        if (!rateLimiterService.isUploadAllowed(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many uploads. Please wait."));
        }

        // Size validation
        if (totalSize <= 0) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid file size"));
        }
        if (totalSize > storageConfig.getMaxFileSizeBytes()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "File exceeds maximum size of " + storageConfig.getMaxFileSizeHuman()));
        }

        try {
            String uploadId = chunkUploadService.initUpload(fileName, totalSize, totalChunks, clientIp);
            return ResponseEntity.ok(Map.of(
                    "uploadId", uploadId,
                    "chunkSize", chunkUploadService.getChunkSize()
            ));
        } catch (ChunkUploadService.UploadRefusedException e) {
            // Said as it is: the storage is full, or the announced chunks do not fit the size
            return ResponseEntity.status(e.tooManyAtOnce() ? HttpStatus.TOO_MANY_REQUESTS : HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", e.getMessage()));
        } catch (RuntimeException e) {
            log.warn("Chunked upload could not be started: {}", e.getMessage());
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Failed to initialize upload"));
        }
    }

    @PostMapping("/upload/chunk")
    public ResponseEntity<?> uploadChunk(
            @RequestParam("uploadId") String uploadId,
            @RequestParam("chunkIndex") int chunkIndex,
            @RequestParam("chunk") MultipartFile chunk,
            HttpServletRequest request) {

        // Validate uploadId format to prevent path traversal
        if (!isValidUploadId(uploadId)) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid upload ID format"));
        }

        // Validate chunk index
        if (chunkIndex < 0 || chunkIndex > 10000) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid chunk index"));
        }

        String clientIp = IpUtils.getClientIp(request);

        // Rate limiting - use chunk-specific limit (higher than regular uploads)
        if (!UploadAdmissionInterceptor.counted(request) && !rateLimiterService.isChunkUploadAllowed(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many requests"));
        }

        try {
            boolean success = chunkUploadService.uploadChunk(uploadId, chunkIndex, chunk, clientIp);
            ChunkUploadService.UploadProgress progress = success ? chunkUploadService.getProgress(uploadId, clientIp) : null;
            if (progress != null) {
                return ResponseEntity.ok(Map.of(
                        "success", true,
                        "uploadedChunks", progress.uploadedChunks(),
                        "totalChunks", progress.totalChunks(),
                        "percentComplete", progress.percentComplete()
                ));
            } else {
                return ResponseEntity.badRequest()
                        .body(Map.of("error", "Failed to upload chunk"));
            }
        } catch (ChunkUploadService.UploadRefusedException e) {
            // The client's to fix (wrong size, wrong index, no such upload), so it is told which
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            // Don't expose internal error details
            log.warn("Chunk upload failed for uploadId {}: {}", uploadId, e.getMessage());
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Failed to upload chunk"));
        }
    }

    @PostMapping("/upload/complete")
    public ResponseEntity<?> completeChunkUpload(
            @RequestParam("uploadId") String uploadId,
            @RequestParam(value = "password", required = false) String password,
            @RequestParam(value = "maxDownloads", required = false) Integer maxDownloads,
            @RequestParam(value = "storageTime", required = false) String storageTime,
            @RequestParam(value = "note", required = false) String note,
            @RequestParam(value = "clientEncrypted", required = false) Boolean clientEncrypted,
            @RequestParam(value = "zeroKnowledge", required = false) Boolean zeroKnowledge,
            @RequestParam(value = "burnAfterReading", required = false) Boolean burnAfterReading,
            HttpServletRequest request,
            Principal principal) {

        // Validate uploadId format
        if (!isValidUploadId(uploadId)) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Invalid upload ID format"));
        }

        String clientIp = IpUtils.getClientIp(request);

        if (chunkUploadService.getProgress(uploadId, clientIp) == null) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Upload session not found"));
        }

        // Sanitize note
        String sanitizedNote = InputSanitizer.sanitizeInput(note);

        UploadRequest uploadRequest = UploadRequest.of(
                password, maxDownloads, storageTime, sanitizedNote,
                clientEncrypted, zeroKnowledge, burnAfterReading,
                discordIdHasher.getHashedDiscordId(principal),
                rateLimiterService.hashIp(clientIp).substring(0, 10));

        // Checked before the session is claimed: a mistyped option should cost a second
        // request, not the whole upload
        String problem = FileStorageService.problemWith(uploadRequest);
        if (problem != null) {
            return ResponseEntity.badRequest().body(new UploadResponse(false, problem, null, null));
        }

        // The chunks are stored straight from where they were uploaded and removed when
        // the block ends, whatever the outcome
        try (ChunkUploadService.CompletedUpload completed = chunkUploadService.completeUpload(uploadId, clientIp)) {

            UploadResponse response = fileStorageService.uploadFile(
                    completed.asMultipartFile("application/octet-stream"), uploadRequest);

            if (response.isSuccess()) {
                return ResponseEntity.ok(response);
            } else {
                return ResponseEntity.badRequest().body(response);
            }

        } catch (ChunkUploadService.UploadRefusedException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            log.warn("Failed to complete upload {}: {}", uploadId, e.getMessage());
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "Failed to complete upload"));
        }
    }

    @GetMapping("/upload/progress/{uploadId}")
    public ResponseEntity<?> getUploadProgress(@PathVariable String uploadId, HttpServletRequest request) {
        if (!isValidUploadId(uploadId)) {
            return ResponseEntity.badRequest().build();
        }
        // Only for whoever started the upload: the answer contains its file name
        ChunkUploadService.UploadProgress progress =
                chunkUploadService.getProgress(uploadId, IpUtils.getClientIp(request));
        if (progress == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(progress);
    }

    @DeleteMapping("/upload/cancel/{uploadId}")
    public ResponseEntity<?> cancelUpload(@PathVariable String uploadId, HttpServletRequest request) {
        if (!isValidUploadId(uploadId)) {
            return ResponseEntity.badRequest().build();
        }
        // Idempotent for the uploader, and no way for anyone else to tell whether the id exists
        chunkUploadService.cancelUpload(uploadId, IpUtils.getClientIp(request));
        return ResponseEntity.ok(Map.of("success", true));
    }

    // ==================== Storage Status ====================

    @GetMapping("/storage/status")
    public ResponseEntity<?> getStorageStatus() {
        long used = fileStorageService.getStorageUsed();
        long limit = fileStorageService.getStorageLimit();
        return ResponseEntity.ok(Map.of(
                "used", used,
                "limit", limit,
                "available", limit - used,
                "usedPercent", (double) used / limit * 100
        ));
    }

    private ResponseEntity<?> handleInvalidPassword(String fileId) {
        boolean shouldDelete = bruteForceProtectionService.recordFailedAttempt(fileId);

        if (shouldDelete) {
            try {
                boolean deleted = fileStorageService.deleteFile(fileId);
                if (deleted) {
                    return ResponseEntity.status(HttpStatus.GONE)
                            .body(Map.of("error",
                                    "File has been deleted due to too many failed password attempts."));
                } else {
                    return ResponseEntity.status(HttpStatus.GONE)
                            .body(Map.of("error",
                                    "File is no longer available."));
                }
            } finally {
                bruteForceProtectionService.markDeletionComplete(fileId);
            }
        }

        int remaining = bruteForceProtectionService.getRemainingAttempts(fileId);
        if (remaining <= 2) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of(
                    "error", "Invalid password",
                    "remainingAttempts", remaining,
                    "warning", "Warning: File will be deleted after " + remaining + " more failed attempts!"
            ));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of(
                "error", "Invalid password",
                "remainingAttempts", remaining
        ));
    }

    private boolean isValidFileId(String fileId) {
        return SecureTokenUtil.isValidAlphanumericId(fileId, 12);
    }

    private boolean isValidUploadId(String uploadId) {
        return SecureTokenUtil.isValidAlphanumericId(uploadId, 16);
    }

    private boolean isValidDeleteToken(String token) {
        return SecureTokenUtil.isValidDeleteToken(token);
    }

    private void addConstantTimeDelay(long startTime) {
        SecureTokenUtil.addConstantTimeDelay(startTime, MIN_RESPONSE_TIME_MS);
    }
}
