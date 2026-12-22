package cc.tmp0.controller;

import cc.tmp0.config.UploadAdmissionInterceptor;
import cc.tmp0.dto.UploadRequest;
import cc.tmp0.dto.UploadResponse;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.ChunkUploadService;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.util.ExpiresParamMapper;
import cc.tmp0.util.InputSanitizer;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The upload API: a file up to {@link ChunkUploadService#getApiChunkSize()} in one request,
 * a larger one in chunks of that size.
 *
 * <p>Cloudflare, in front of the site, refuses any request over 100 MB, so a file of up to
 * 2 GB cannot travel in one. Chunked uploads are the sessions the web page uses
 * ({@link ChunkUploadService}), with larger chunks. Starting an upload, in one request or in
 * chunks, counts against the upload limit; that happens
 * in {@link UploadAdmissionInterceptor}, before the body is read.
 *
 * <pre>
 *   curl -F "file=@report.pdf" https://tmp0.cc/api/v2/upload
 * </pre>
 */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
@Slf4j
public class ApiUploadController {

    private static final String SITE = "https://tmp0.cc";
    private static final int MAX_NOTE_LENGTH = 500;

    private final FileStorageService fileStorageService;
    private final ChunkUploadService chunkUploadService;
    private final RateLimiterService rateLimiterService;

    // ==================== One request ====================

    /** A file in one request, up to the API chunk size. */
    @PostMapping("/v2/upload")
    public ResponseEntity<Map<String, Object>> upload(
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "password", required = false) String password,
            @RequestParam(value = "expires", required = false) String expires,
            @RequestParam(value = "maxDownloads", required = false) Integer maxDownloads,
            @RequestParam(value = "note", required = false) String note,
            @RequestParam(value = "burnAfterReading", required = false) Boolean burnAfterReading,
            @RequestParam(value = "clientEncrypted", required = false) Boolean clientEncrypted,
            HttpServletRequest request) {
        if (file == null || file.isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, "No file provided or file is empty.");
        }
        // The body filter goes by Content-Length; a body sent without one gets this far
        if (file.getSize() > chunkUploadService.getApiChunkSize()) {
            return error(HttpStatus.CONTENT_TOO_LARGE, "A file over " + megabytes(chunkUploadService.getApiChunkSize())
                    + " is uploaded in chunks: start with POST /api/v2/upload/init.");
        }
        if (maxDownloads != null && maxDownloads <= 0) {
            return error(HttpStatus.BAD_REQUEST, "maxDownloads must be at least 1.");
        }
        UploadRequest options = options(password, expires, maxDownloads, note, burnAfterReading, clientEncrypted, request);
        return answer(fileStorageService.uploadFile(file, options), options, maxDownloads, burnAfterReading);
    }

    // ==================== Chunks ====================

    /** Starts a chunked upload; the answer says how large the chunks are and how many. */
    @PostMapping("/v2/upload/init")
    public ResponseEntity<Map<String, Object>> init(@RequestParam("fileName") String fileName,
                                                    @RequestParam("fileSize") long fileSize,
                                                    HttpServletRequest request) {
        String clientIp = IpUtils.getClientIp(request);
        String uploadId;
        try {
            uploadId = chunkUploadService.initApiUpload(fileName, fileSize, clientIp);
        } catch (ChunkUploadService.UploadRefusedException e) {
            return error(e.tooManyAtOnce() ? HttpStatus.TOO_MANY_REQUESTS : HttpStatus.BAD_REQUEST, e.getMessage());
        } catch (RuntimeException e) {
            log.warn("API upload could not be started: {}", e.getMessage());
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to start the upload.");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("uploadId", uploadId);
        body.put("chunkSize", chunkUploadService.getApiChunkSize());
        body.put("totalChunks", chunkUploadService.getProgress(uploadId, clientIp).totalChunks());
        return ResponseEntity.ok(body);
    }

    /** One chunk. Chunks may come in any order, several at once, and again if one failed. */
    @PostMapping("/v2/upload/chunk")
    public ResponseEntity<Map<String, Object>> chunk(@RequestParam("uploadId") String uploadId,
                                                     @RequestParam("chunkIndex") int chunkIndex,
                                                     @RequestParam("chunk") MultipartFile chunk,
                                                     HttpServletRequest request) {
        String clientIp = IpUtils.getClientIp(request);
        if (!knownUpload(uploadId, clientIp)) {
            return uploadNotFound();
        }
        try {
            if (!chunkUploadService.uploadChunk(uploadId, chunkIndex, chunk, clientIp)) {
                return error(HttpStatus.INTERNAL_SERVER_ERROR, "The chunk could not be stored. Send it again.");
            }
        } catch (ChunkUploadService.UploadRefusedException e) {
            // Wrong size or index, or the upload is being completed: the client's to fix
            return error(HttpStatus.BAD_REQUEST, e.getMessage());
        }
        ChunkUploadService.UploadProgress progress = chunkUploadService.getProgress(uploadId, clientIp);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("uploadedChunks", progress == null ? 0 : progress.uploadedChunks());
        body.put("totalChunks", progress == null ? 0 : progress.totalChunks());
        return ResponseEntity.ok(body);
    }

    /** Stores the upload once every chunk is there; the options are those of a one-request upload. */
    @PostMapping("/v2/upload/complete")
    public ResponseEntity<Map<String, Object>> complete(
            @RequestParam("uploadId") String uploadId,
            @RequestParam(value = "password", required = false) String password,
            @RequestParam(value = "expires", required = false) String expires,
            @RequestParam(value = "maxDownloads", required = false) Integer maxDownloads,
            @RequestParam(value = "note", required = false) String note,
            @RequestParam(value = "burnAfterReading", required = false) Boolean burnAfterReading,
            @RequestParam(value = "clientEncrypted", required = false) Boolean clientEncrypted,
            HttpServletRequest request) {
        String clientIp = IpUtils.getClientIp(request);
        if (!knownUpload(uploadId, clientIp)) {
            return uploadNotFound();
        }
        // Checked before the upload is claimed: a mistyped option costs one more request, not the chunks
        if (maxDownloads != null && maxDownloads <= 0) {
            return error(HttpStatus.BAD_REQUEST, "maxDownloads must be at least 1.");
        }
        UploadRequest options = options(password, expires, maxDownloads, note, burnAfterReading, clientEncrypted, request);
        String problem = FileStorageService.problemWith(options);
        if (problem != null) {
            return error(HttpStatus.BAD_REQUEST, problem);
        }
        // The chunks are stored from where they were uploaded and removed when the block ends
        try (ChunkUploadService.CompletedUpload completed = chunkUploadService.completeUpload(uploadId, clientIp)) {
            return answer(fileStorageService.uploadFile(completed.asMultipartFile("application/octet-stream"), options),
                    options, maxDownloads, burnAfterReading);
        } catch (ChunkUploadService.UploadRefusedException e) {
            // Chunks missing; the upload stays open for them
            return error(HttpStatus.BAD_REQUEST, e.getMessage());
        } catch (Exception e) {
            log.warn("API upload could not be completed: {}", e.getMessage());
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to complete the upload.");
        }
    }

    /** Gives up an upload and its chunks. Answers the same whether or not there was one. */
    @DeleteMapping("/v2/upload/{uploadId}")
    public ResponseEntity<Map<String, Object>> cancel(@PathVariable String uploadId, HttpServletRequest request) {
        if (SecureTokenUtil.isValidAlphanumericId(uploadId, 16)) {
            chunkUploadService.cancelUpload(uploadId, IpUtils.getClientIp(request));
        }
        return ResponseEntity.ok(Map.of("success", true));
    }

    // ==================== ShareX ====================

    /**
     * ShareX configuration for files and images, as a download. ShareX sends every file in one
     * request, so it is limited to what {@code POST /api/v2/upload} takes.
     *
     * @param expires          storage time (1h, 6h, 12h, 1d, 3d, 7d, 14d, 30d), default 7d
     * @param burnAfterReading delete after the first download
     */
    @GetMapping(value = "/v1/sharex-config", produces = "application/json")
    public ResponseEntity<?> getShareXConfig(
            @RequestParam(value = "expires", required = false, defaultValue = "7d") String expires,
            @RequestParam(value = "burnAfterReading", required = false, defaultValue = "false") boolean burnAfterReading,
            HttpServletRequest request) {
        if (!rateLimiterService.isFileInfoAllowed(IpUtils.getClientIp(request))) {
            return tooManyRequests();
        }
        String burnArg = burnAfterReading ? ",\n    \"burnAfterReading\": \"true\"" : "";
        return sxcu("tmp0.cc.sxcu", fileUploaderConfig("tmp0.cc",
                "\"expires\": \"" + ExpiresParamMapper.map(expires) + "\"" + burnArg));
    }

    /**
     * ShareX configuration for text and code, using the paste API with language detection.
     *
     * @param autoDetect       detect the programming language, default true
     * @param expires          storage time, default 7d
     * @param burnAfterReading delete after the first view
     */
    @GetMapping(value = "/v1/sharex-text-config", produces = "application/json")
    public ResponseEntity<?> getShareXTextConfig(
            @RequestParam(value = "autoDetect", required = false, defaultValue = "true") boolean autoDetect,
            @RequestParam(value = "expires", required = false, defaultValue = "7d") String expires,
            @RequestParam(value = "burnAfterReading", required = false, defaultValue = "false") boolean burnAfterReading,
            HttpServletRequest request) {
        if (!rateLimiterService.isFileInfoAllowed(IpUtils.getClientIp(request))) {
            return tooManyRequests();
        }
        String burnParam = burnAfterReading ? "&burnAfterReading=true" : "";
        String config = String.format("""
            {
              "Version": "16.1.0",
              "Name": "tmp0.cc (Text/Code)",
              "DestinationType": "TextUploader",
              "RequestMethod": "POST",
              "RequestURL": "https://tmp0.cc/api/snippet/create?autoDetect=%s&expires=%s%s",
              "Body": "Binary",
              "Headers": {
                "Content-Type": "text/plain"
              },
              "URL": "{json:fullUrl}",
              "DeletionURL": "{json:deleteUrl}",
              "ErrorMessage": "{json:error}"
            }
            """, autoDetect, ExpiresParamMapper.map(expires), burnParam);
        return sxcu("tmp0.cc-text.sxcu", config);
    }

    /** The files configuration with burnAfterReading always spelled out; kept for links that point here. */
    @GetMapping(value = "/v1/sharex-v2-config", produces = "application/json")
    public ResponseEntity<?> getShareXV2Config(
            @RequestParam(value = "expires", required = false, defaultValue = "7d") String expires,
            @RequestParam(value = "burnAfterReading", required = false, defaultValue = "false") boolean burnAfterReading,
            HttpServletRequest request) {
        if (!rateLimiterService.isFileInfoAllowed(IpUtils.getClientIp(request))) {
            return tooManyRequests();
        }
        return sxcu("tmp0.cc-v2.sxcu", fileUploaderConfig("tmp0.cc (API v2)",
                "\"expires\": \"" + ExpiresParamMapper.map(expires) + "\",\n    \"burnAfterReading\": \"" + burnAfterReading + "\""));
    }

    private static String fileUploaderConfig(String name, String arguments) {
        return String.format("""
            {
              "Version": "16.1.0",
              "Name": "%s",
              "DestinationType": "ImageUploader, TextUploader, FileUploader",
              "RequestMethod": "POST",
              "RequestURL": "https://tmp0.cc/api/v2/upload",
              "Body": "MultipartFormData",
              "FileFormName": "file",
              "Arguments": {
                %s
              },
              "URL": "{json:fullUrl}",
              "ThumbnailURL": "{json:fullUrl}",
              "DeletionURL": "{json:deleteUrl}",
              "ErrorMessage": "{json:error}"
            }
            """, name, arguments);
    }

    private static ResponseEntity<?> sxcu(String fileName, String config) {
        return ResponseEntity.ok()
                .header("Content-Disposition", "attachment; filename=\"" + fileName + "\"")
                .body(config);
    }

    private static ResponseEntity<?> tooManyRequests() {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", "60")
                .body(errorBody("Rate limit exceeded. Please try again later.", 429));
    }

    // ==================== Helpers ====================

    private UploadRequest options(String password, String expires, Integer maxDownloads, String note,
                                  Boolean burnAfterReading, Boolean clientEncrypted, HttpServletRequest request) {
        // The note is cut off, not refused, as the API always did
        String cut = note != null && note.length() > MAX_NOTE_LENGTH ? note.substring(0, MAX_NOTE_LENGTH) : note;
        return UploadRequest.of(password, maxDownloads, ExpiresParamMapper.map(expires),
                InputSanitizer.sanitizeInput(cut), clientEncrypted, false, burnAfterReading, null,
                rateLimiterService.hashIp(IpUtils.getClientIp(request)).substring(0, 10));
    }

    /** Whether this client has an upload by that id: the same answer for "no such upload" and "not yours". */
    private boolean knownUpload(String uploadId, String clientIp) {
        return SecureTokenUtil.isValidAlphanumericId(uploadId, 16)
                && chunkUploadService.getProgress(uploadId, clientIp) != null;
    }

    /**
     * 410, not 404: a 404 under /api/ counts as a guessed link for the bot patterns, and a
     * script still sending the chunks of an expired upload would land there. Upload ids are
     * too long to guess, and bound to the address, so nothing is lost by not counting.
     */
    private static ResponseEntity<Map<String, Object>> uploadNotFound() {
        return error(HttpStatus.GONE, "No such upload: it was completed or cancelled, or expired after 60 minutes without a chunk.");
    }

    private static ResponseEntity<Map<String, Object>> answer(UploadResponse response, UploadRequest options,
                                                              Integer maxDownloads, Boolean burnAfterReading) {
        if (!response.isSuccess()) {
            Map<String, Object> error = errorBody(response.getMessage(), 400);
            if (response.getBlocked() != null) {
                error.put("blocked", response.getBlocked());
            }
            return ResponseEntity.badRequest().body(error);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("fileId", response.getFileId());
        result.put("sha256", response.getSha256());
        result.put("url", response.getDownloadUrl());
        result.put("fullUrl", SITE + response.getDownloadUrl());
        result.put("directDownloadUrl", SITE + "/api/file/" + response.getFileId() + "/download");
        result.put("deleteToken", response.getDeleteToken());
        result.put("deleteUrl", SITE + "/delete/" + response.getFileId() + "?token=" + response.getDeleteToken());
        Map<String, Object> fileInfo = new LinkedHashMap<>();
        fileInfo.put("expires", options.getStorageTime());
        if (maxDownloads != null) {
            fileInfo.put("maxDownloads", maxDownloads);
        }
        if (Boolean.TRUE.equals(burnAfterReading)) {
            fileInfo.put("burnAfterReading", true);
        }
        result.put("fileInfo", fileInfo);
        return ResponseEntity.ok(result);
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(errorBody(message, status.value()));
    }

    private static Map<String, Object> errorBody(String message, int statusCode) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("success", false);
        error.put("error", message);
        error.put("statusCode", statusCode);
        return error;
    }

    private static String megabytes(long bytes) {
        return bytes / (1024 * 1024) + " MB";
    }
}
