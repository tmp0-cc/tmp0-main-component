package cc.tmp0.controller;

import cc.tmp0.security.BruteForceProtectionService;
import cc.tmp0.security.CsrfTokenService;
import cc.tmp0.security.DeleteBruteForceService;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.LanguageDetectionService;
import cc.tmp0.service.SnippetService;
import cc.tmp0.util.ExpiresParamMapper;
import cc.tmp0.util.InputSanitizer;
import cc.tmp0.service.SnippetService.*;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import cc.tmp0.security.DiscordIdHasher;
import cc.tmp0.service.DiscordOAuthService;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/snippet")
@RequiredArgsConstructor
@Slf4j
public class SnippetController {

    private final SnippetService snippetService;
    private final RateLimiterService rateLimiterService;
    private final CsrfTokenService csrfTokenService;
    private final DeleteBruteForceService deleteBruteForceService;
    private final BruteForceProtectionService bruteForceProtectionService;
    private final LanguageDetectionService languageDetectionService;
    private final DiscordIdHasher discordIdHasher;

    private static final long MIN_RESPONSE_TIME_MS = 200;

    /**
     * Public API endpoint for creating snippets (JSON-based, no CSRF required)
     * Rate limited to 5 requests per minute per IP
     */
    public record ApiSnippetRequest(
            String content,
            String language,
            String title,
            String password,
            String expires,
            Integer maxDownloads,
            Boolean autoDetect,  // Auto-detect language from content (default: true)
            Boolean burnAfterReading,  // Delete snippet after first view (default: false)
            Boolean clientEncrypted  // Content is base64 of the tmp0 E2E format (default: false)
    ) {}

    @PostMapping(value = "/create", consumes = "application/json", produces = "application/json")
    public ResponseEntity<?> createSnippetApi(
            @RequestBody ApiSnippetRequest apiRequest,
            HttpServletRequest request) {

        String clientIp = IpUtils.getClientIp(request);

        // Strict API rate limiting: 5 requests per minute
        if (!rateLimiterService.isApiSnippetAllowed(clientIp)) {
            int remaining = rateLimiterService.getRemainingApiSnippets(clientIp);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header("X-RateLimit-Remaining", String.valueOf(remaining))
                    .header("X-RateLimit-Limit", "5")
                    .header("Retry-After", "60")
                    .body(Map.of(
                            "success", false,
                            "error", "Rate limit exceeded. Maximum 5 requests per minute.",
                            "retryAfter", 60
                    ));
        }

        // Validate content
        if (apiRequest.content() == null || apiRequest.content().isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "error", "Content is required"
            ));
        }

        // Map expires to storageTime format
        String storageTime = ExpiresParamMapper.map(apiRequest.expires());

        // Determine language: use provided language, or auto-detect if enabled (default: true)
        String language = apiRequest.language();
        boolean clientEncrypted = Boolean.TRUE.equals(apiRequest.clientEncrypted());
        // Ciphertext has no language to detect
        boolean shouldAutoDetect = !clientEncrypted && (apiRequest.autoDetect() == null || apiRequest.autoDetect());

        if ((language == null || language.isEmpty() || "plain".equalsIgnoreCase(language)) && shouldAutoDetect) {
            language = languageDetectionService.detectLanguage(apiRequest.content(), apiRequest.title());
        }
        if (language == null || language.isEmpty()) {
            language = "plain";
        }

        boolean burnAfterReading = apiRequest.burnAfterReading() != null && apiRequest.burnAfterReading();

        SnippetCreateRequest createRequest = new SnippetCreateRequest(
                apiRequest.content(),
                language,
                InputSanitizer.sanitizeInput(apiRequest.title()),
                apiRequest.password(),
                apiRequest.maxDownloads(),
                storageTime,
                clientEncrypted,
                burnAfterReading,
                null // API endpoints are stateless, no Discord session
        );

        SnippetCreateResponse response = snippetService.createSnippet(createRequest);

        if (response.success()) {
            return ResponseEntity.ok(buildApiSuccessResponse(response, language, burnAfterReading));
        } else {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "error", response.message()
            ));
        }
    }

    /**
     * Plain text API endpoint - content is sent as raw body, options as query params
     * Much easier for piping code: cat file.py | curl -X POST "url?language=python" -d @-
     */
    @PostMapping(value = "/create", consumes = "text/plain", produces = "application/json")
    public ResponseEntity<?> createSnippetPlainText(
            @RequestBody String content,
            @RequestParam(value = "language", required = false) String language,
            @RequestParam(value = "title", required = false) String title,
            @RequestParam(value = "password", required = false) String password,
            @RequestParam(value = "expires", required = false) String expires,
            @RequestParam(value = "maxDownloads", required = false) Integer maxDownloads,
            @RequestParam(value = "autoDetect", required = false, defaultValue = "true") Boolean autoDetect,
            @RequestParam(value = "burnAfterReading", required = false) Boolean burnAfterReading,
            @RequestParam(value = "clientEncrypted", required = false, defaultValue = "false") boolean clientEncrypted,
            HttpServletRequest request) {

        String clientIp = IpUtils.getClientIp(request);

        // Strict API rate limiting: 5 requests per minute
        if (!rateLimiterService.isApiSnippetAllowed(clientIp)) {
            int remaining = rateLimiterService.getRemainingApiSnippets(clientIp);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header("X-RateLimit-Remaining", String.valueOf(remaining))
                    .header("X-RateLimit-Limit", "5")
                    .header("Retry-After", "60")
                    .body(Map.of(
                            "success", false,
                            "error", "Rate limit exceeded. Maximum 5 requests per minute.",
                            "retryAfter", 60
                    ));
        }

        // Validate content
        if (content == null || content.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "error", "Content is required"
            ));
        }

        String storageTime = ExpiresParamMapper.map(expires);

        // Determine language: use provided language, or auto-detect if enabled (default: true)
        String detectedLanguage = language;
        if ((detectedLanguage == null || detectedLanguage.isEmpty() || "plain".equalsIgnoreCase(detectedLanguage))
                && autoDetect && !clientEncrypted) { // ciphertext has no language to detect
            detectedLanguage = languageDetectionService.detectLanguage(content, title);
        }
        if (detectedLanguage == null || detectedLanguage.isEmpty()) {
            detectedLanguage = "plain";
        }

        boolean isBurnAfterReading = burnAfterReading != null && burnAfterReading;

        SnippetCreateRequest createRequest = new SnippetCreateRequest(
                content,
                detectedLanguage,
                InputSanitizer.sanitizeInput(title),
                password,
                maxDownloads,
                storageTime,
                clientEncrypted,
                isBurnAfterReading,
                null // Plain text API is stateless
        );

        SnippetCreateResponse response = snippetService.createSnippet(createRequest);

        if (response.success()) {
            return ResponseEntity.ok(buildApiSuccessResponse(response, detectedLanguage, isBurnAfterReading));
        } else {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "error", response.message()
            ));
        }
    }

    private Map<String, Object> buildApiSuccessResponse(SnippetCreateResponse response, String language, boolean burnAfterReading) {
        if (burnAfterReading) {
            return Map.ofEntries(
                    Map.entry("success", true),
                    Map.entry("snippetId", response.snippetId()),
                    Map.entry("url", response.url()),
                    Map.entry("fullUrl", "https://tmp0.cc" + response.url()),
                    Map.entry("rawUrl", "https://tmp0.cc/api/snippet/" + response.snippetId() + "/raw"),
                    Map.entry("deleteToken", response.deleteToken()),
                    Map.entry("deleteUrl", "https://tmp0.cc/paste/" + response.snippetId() + "/delete?token=" + response.deleteToken()),
                    Map.entry("language", language),
                    Map.entry("burnAfterReading", true)
            );
        }
        return Map.of(
                "success", true,
                "snippetId", response.snippetId(),
                "url", response.url(),
                "fullUrl", "https://tmp0.cc" + response.url(),
                "rawUrl", "https://tmp0.cc/api/snippet/" + response.snippetId() + "/raw",
                "deleteToken", response.deleteToken(),
                "deleteUrl", "https://tmp0.cc/paste/" + response.snippetId() + "/delete?token=" + response.deleteToken(),
                "language", language
        );
    }

    @PostMapping
    public ResponseEntity<?> createSnippet(
            @RequestParam("content") String content,
            @RequestParam(value = "language", required = false) String language,
            @RequestParam(value = "title", required = false) String title,
            @RequestParam(value = "password", required = false) String password,
            @RequestParam(value = "maxDownloads", required = false) Integer maxDownloads,
            @RequestParam(value = "storageTime", required = false) String storageTime,
            @RequestParam(value = "clientEncrypted", required = false) Boolean clientEncrypted,
            @RequestParam(value = "burnAfterReading", required = false) Boolean burnAfterReading,
            @RequestParam(value = "csrfToken", required = false) String csrfToken,
            HttpServletRequest request,
            Principal principal) {

        // CSRF validation
        if (!csrfTokenService.validateToken(csrfToken, principal)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("success", false, "message", "Invalid security token. Please refresh the page."));
        }

        String clientIp = IpUtils.getClientIp(request);

        // Rate limiting
        if (!rateLimiterService.isUploadAllowed(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("success", false, "message", "Too many uploads. Please wait before trying again."));
        }

        // Sanitize inputs
        String sanitizedTitle = InputSanitizer.sanitizeInput(title);

        SnippetCreateRequest createRequest = new SnippetCreateRequest(
                content,
                language,
                sanitizedTitle,
                clientEncrypted != null && clientEncrypted ? null : password,
                maxDownloads,
                storageTime,
                clientEncrypted != null && clientEncrypted,
                burnAfterReading != null && burnAfterReading,
                discordIdHasher.getHashedDiscordId(principal)
        );

        SnippetCreateResponse response = snippetService.createSnippet(createRequest);

        if (response.success()) {
            return ResponseEntity.ok(Map.of(
                    "success", true,
                    "message", response.message(),
                    "snippetId", response.snippetId(),
                    "url", response.url(),
                    "deleteToken", response.deleteToken()
            ));
        } else {
            return ResponseEntity.badRequest().body(Map.of(
                    "success", false,
                    "message", response.message()
            ));
        }
    }

    @GetMapping("/{snippetId}/info")
    public ResponseEntity<?> getSnippetInfo(
            @PathVariable String snippetId,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();

        if (!isValidSnippetId(snippetId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().build();
        }

        String clientIp = IpUtils.getClientIp(request);

        if (!rateLimiterService.isFileInfoAllowed(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many requests. Please wait."));
        }

        SnippetInfoResponse info = snippetService.getSnippetInfo(snippetId);
        addConstantTimeDelay(startTime);

        if (!info.available()) {
            return ResponseEntity.ok(Map.of(
                    "available", false,
                    "message", info.message()
            ));
        }

        // LinkedHashMap, not Map.ofEntries: title, remainingDownloads and expiresAt
        // are nullable, and Map.entry rejects null values with a NullPointerException.
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("available", true);
        body.put("snippetId", info.snippetId());
        body.put("title", info.title());
        body.put("language", info.language());
        body.put("lineCount", info.lineCount());
        body.put("charCount", info.charCount());
        body.put("passwordProtected", info.passwordProtected());
        body.put("clientEncrypted", info.clientEncrypted());
        body.put("burnAfterReading", info.burnAfterReading());
        body.put("remainingDownloads", info.remainingDownloads());
        body.put("expiresAt", info.expiresAt());
        return ResponseEntity.ok(body);
    }

    @PostMapping("/{snippetId}/content")
    public ResponseEntity<?> getSnippetContent(
            @PathVariable String snippetId,
            @RequestParam(value = "password", required = false) String password,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();

        if (!isValidSnippetId(snippetId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid snippet ID"));
        }

        String clientIp = IpUtils.getClientIp(request);

        if (!rateLimiterService.isDownloadAllowed(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many requests. Please wait."));
        }

        boolean guessing = password != null && !password.isEmpty();
        if (guessing && !bruteForceProtectionService.beginAttempt(attemptKey(snippetId))) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", TOO_MANY_GUESSES));
        }
        try {
            SnippetContentResponse response = snippetService.getSnippetContent(snippetId, password);
            addConstantTimeDelay(startTime);

            if (!response.success()) {
                if (response.error() == ContentError.INVALID_PASSWORD) {
                    WrongPassword wrong = countWrongPassword(snippetId);
                    if (wrong.deleted()) {
                        return ResponseEntity.status(HttpStatus.GONE)
                                .body(Map.of("error", "Snippet deleted due to too many failed password attempts."));
                    }
                    return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                            .body(Map.of("error", "Invalid password", "remainingAttempts", wrong.remainingAttempts()));
                }

                return ResponseEntity.badRequest().body(Map.of("error", response.message()));
            }

            bruteForceProtectionService.clearAttempts(attemptKey(snippetId));

            return ResponseEntity.ok(Map.of(
                    "success", true,
                    "content", response.content(),
                    "language", response.language(),
                    "title", response.title() != null ? response.title() : "",
                    "lineCount", response.lineCount(),
                    "charCount", response.charCount()
            ));
        } finally {
            if (guessing) {
                bruteForceProtectionService.endAttempt(attemptKey(snippetId));
            }
        }
    }

    private static final String TOO_MANY_GUESSES = "Too many password attempts at the same time. Please try again.";

    private static String attemptKey(String snippetId) {
        return "snippet:" + snippetId;
    }

    @GetMapping("/{snippetId}/raw")
    public ResponseEntity<?> getSnippetRaw(
            @PathVariable String snippetId,
            @RequestParam(value = "password", required = false) String password,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();

        if (!isValidSnippetId(snippetId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().body("Invalid snippet ID");
        }

        String clientIp = IpUtils.getClientIp(request);

        if (!rateLimiterService.isDownloadAllowed(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body("Too many requests");
        }

        boolean guessing = password != null && !password.isEmpty();
        if (guessing && !bruteForceProtectionService.beginAttempt(attemptKey(snippetId))) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).contentType(MediaType.TEXT_PLAIN)
                    .body(TOO_MANY_GUESSES);
        }
        try {
            SnippetContentResponse response = snippetService.getSnippetContent(snippetId, password);
            addConstantTimeDelay(startTime);

            if (!response.success()) {
                if (response.error() == ContentError.INVALID_PASSWORD) {
                    // Same accounting as the page's own request. This route used to answer a wrong
                    // password without counting it, so the five attempts of the page could be
                    // sidestepped by guessing here for as long as one liked.
                    WrongPassword wrong = countWrongPassword(snippetId);
                    return wrong.deleted()
                            ? ResponseEntity.status(HttpStatus.GONE).contentType(MediaType.TEXT_PLAIN)
                                    .body("Snippet deleted due to too many failed password attempts.")
                            : ResponseEntity.status(HttpStatus.UNAUTHORIZED).contentType(MediaType.TEXT_PLAIN)
                                    .body("Invalid password (" + wrong.remainingAttempts() + " attempts remaining)");
                }
                return ResponseEntity.badRequest().contentType(MediaType.TEXT_PLAIN).body(response.message());
            }

            bruteForceProtectionService.clearAttempts(attemptKey(snippetId));

            return ResponseEntity.ok()
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(response.content());
        } finally {
            if (guessing) {
                bruteForceProtectionService.endAttempt(attemptKey(snippetId));
            }
        }
    }

    /**
     * Asking about a paste must not use it up. Spring answers HEAD with the GET handler when
     * there is no other, and that one counts a view and burns a burn-after-reading paste: a
     * link checker looking at the address destroyed what it pointed to.
     */
    @RequestMapping(value = "/{snippetId}/raw", method = RequestMethod.HEAD)
    public ResponseEntity<Void> headSnippetRaw(@PathVariable String snippetId, HttpServletRequest request) {
        if (!isValidSnippetId(snippetId)) {
            return ResponseEntity.badRequest().build();
        }
        if (!rateLimiterService.isFileInfoAllowed(IpUtils.getClientIp(request))) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
        }
        return snippetService.getSnippetInfo(snippetId).available()
                ? ResponseEntity.ok().contentType(MediaType.TEXT_PLAIN).build()
                : ResponseEntity.notFound().build();
    }

    private record WrongPassword(boolean deleted, int remainingAttempts) {}

    /**
     * Counts a wrong password against the snippet and deletes it once the attempts are used up.
     * Every route that checks a snippet password has to come through here.
     */
    private WrongPassword countWrongPassword(String snippetId) {
        String key = attemptKey(snippetId);
        if (bruteForceProtectionService.recordFailedAttempt(key)) {
            try {
                snippetService.deleteByToken(snippetId, null); // Force delete
            } finally {
                bruteForceProtectionService.markDeletionComplete(key);
            }
            return new WrongPassword(true, 0);
        }
        return new WrongPassword(false, bruteForceProtectionService.getRemainingAttempts(key));
    }

    @DeleteMapping("/{snippetId}")
    public ResponseEntity<?> deleteSnippet(
            @PathVariable String snippetId,
            @RequestParam("token") String token,
            HttpServletRequest request) {

        long startTime = System.currentTimeMillis();

        if (!isValidSnippetId(snippetId)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid snippet ID"));
        }

        if (!isValidDeleteToken(token)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid token format"));
        }

        String clientIp = IpUtils.getClientIp(request);

        if (deleteBruteForceService.isBlocked(clientIp)) {
            addConstantTimeDelay(startTime);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many failed attempts. Please try again later."));
        }

        boolean deleted = snippetService.deleteByToken(snippetId, token);
        addConstantTimeDelay(startTime);

        if (deleted) {
            deleteBruteForceService.clearAttempts(clientIp);
            return ResponseEntity.ok(Map.of("success", true, "message", "Snippet deleted successfully"));
        } else {
            deleteBruteForceService.recordFailedAttempt(clientIp);
            int remaining = deleteBruteForceService.getRemainingAttempts(clientIp);
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Invalid delete token or snippet not found", "remainingAttempts", remaining));
        }
    }

    private boolean isValidSnippetId(String snippetId) {
        return SecureTokenUtil.isValidAlphanumericId(snippetId, 12);
    }

    private boolean isValidDeleteToken(String token) {
        return SecureTokenUtil.isValidDeleteToken(token);
    }

    private void addConstantTimeDelay(long startTime) {
        SecureTokenUtil.addConstantTimeDelay(startTime, MIN_RESPONSE_TIME_MS);
    }
}
