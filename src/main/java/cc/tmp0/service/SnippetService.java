package cc.tmp0.service;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.entity.Snippet;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.security.ClientSignals;
import cc.tmp0.util.SecureTokenUtil;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
@Slf4j
public class SnippetService {

    private final SnippetRepository snippetRepository;
    private final BCryptPasswordEncoder passwordEncoder;
    private final AnalyticsService analyticsService;

    private static final int MAX_LINES = 10000;
    private static final String E2E_HEADER_BASE64 = "RTJFA"; // "E2E\x01", as far as base64 fixes it without the salt
    private static final int E2E_MIN_BASE64_LENGTH = 64; // header, salt, IV and GCM tag: 48 bytes
    private static final int MAX_CHARS = 500000; // 500KB per snippet (increased for API users)
    private static final long MAX_TOTAL_STORAGE_CHARS = 100_000_000L; // 100MB total for all snippets
    private static final int MAX_PASSWORD_BYTES = 72;

    private static final Set<String> VALID_STORAGE_TIMES = Set.of("1h", "6h", "12h", "1d", "7d", "30d");

    // Caffeine cache for snippet info lookups — short TTL since snippets can expire/reach max downloads
    private final Cache<String, SnippetInfoResponse> snippetInfoCache = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterWrite(30, TimeUnit.SECONDS)
            .build();

    // Whitelist of supported languages for syntax highlighting (Prism.js compatible)
    private static final Set<String> VALID_LANGUAGES = Set.of(
            "plain", "text", "txt",
            "java", "python", "py", "javascript", "js", "typescript", "ts",
            "c", "cpp", "csharp", "cs", "go", "rust", "ruby", "php", "swift", "kotlin",
            "html", "css", "scss", "less", "xml", "json", "yaml", "yml", "toml",
            "sql", "bash", "shell", "sh", "powershell", "ps1", "dockerfile", "docker",
            "markdown", "md", "latex", "tex",
            "lua", "perl", "r", "scala", "groovy", "clojure", "elixir", "erlang",
            "haskell", "ocaml", "fsharp", "dart", "julia", "nim", "zig",
            "nginx", "apache", "makefile", "cmake", "gradle",
            "ini", "properties", "env", "log", "stacktrace",
            "diff", "patch", "git", "graphql", "protobuf", "regex"
    );

    public record SnippetCreateRequest(
            String content,
            String language,
            String title,
            String password,
            Integer maxDownloads,
            String storageTime,
            boolean clientEncrypted,
            boolean burnAfterReading,
            String discordUserId
    ) {}

    public record SnippetCreateResponse(
            boolean success,
            String message,
            String snippetId,
            String url,
            String deleteToken
    ) {}

    public record SnippetInfoResponse(
            boolean available,
            String message,
            String snippetId,
            String title,
            String language,
            int lineCount,
            int charCount,
            boolean passwordProtected,
            boolean clientEncrypted,
            boolean burnAfterReading,
            Integer remainingDownloads,
            LocalDateTime expiresAt
    ) {}

    /** Why a snippet's content was not handed out. */
    public enum ContentError { NOT_FOUND, EXPIRED, MAX_VIEWS, PASSWORD_REQUIRED, INVALID_PASSWORD }

    /**
     * @param error null on success
     */
    public record SnippetContentResponse(
            boolean success,
            String message,
            String content,
            String language,
            String title,
            int lineCount,
            int charCount,
            ContentError error
    ) {
        static SnippetContentResponse failure(ContentError error, String message) {
            return new SnippetContentResponse(false, message, null, null, null, 0, 0, error);
        }
    }

    @Transactional
    public SnippetCreateResponse createSnippet(SnippetCreateRequest request) {
        String content = request.content();

        if (content == null || content.isEmpty()) {
            return new SnippetCreateResponse(false, "Content is empty", null, null, null);
        }

        // The client sets the flag and it changes how the paste is checked and shown, so it has to
        // look true. Like the check for files, this reads only the public header.
        if (request.clientEncrypted()
                && (content.length() < E2E_MIN_BASE64_LENGTH || !content.startsWith(E2E_HEADER_BASE64))) {
            return new SnippetCreateResponse(false,
                    "This paste is marked as end-to-end encrypted, but it is not in the tmp0 E2E format", null, null, null);
        }

        int charCount = content.length();
        if (charCount > MAX_CHARS) {
            return new SnippetCreateResponse(false, "Content exceeds maximum of " + MAX_CHARS + " characters", null, null, null);
        }

        int lineCount = countLines(content);
        if (lineCount > MAX_LINES) {
            return new SnippetCreateResponse(false, "Content exceeds maximum of " + MAX_LINES + " lines", null, null, null);
        }

        if (request.maxDownloads() != null && request.maxDownloads() <= 0) {
            return new SnippetCreateResponse(false, "The view limit must be at least 1", null, null, null);
        }
        // bcrypt reads 72 bytes and no more, and the encoder throws on anything longer
        if (request.password() != null && !request.clientEncrypted()
                && request.password().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES) {
            return new SnippetCreateResponse(false, "The password is too long, keep it under "
                    + MAX_PASSWORD_BYTES + " bytes", null, null, null);
        }

        // Check total storage limit
        Long currentStorage = snippetRepository.getTotalStorageUsed();
        if (currentStorage == null) currentStorage = 0L;
        if (currentStorage + charCount > MAX_TOTAL_STORAGE_CHARS) {
            log.warn("Snippet storage limit reached: {} chars used of {} max", currentStorage, MAX_TOTAL_STORAGE_CHARS);
            return new SnippetCreateResponse(false, "Storage limit reached. Please try again later.", null, null, null);
        }

        String snippetId = SecureTokenUtil.generateId();
        String deleteToken = SecureTokenUtil.generateDeleteToken();
        LocalDateTime expiresAt = SecureTokenUtil.calculateExpiryTime(request.storageTime());

        String passwordHash = null;
        if (request.password() != null && !request.password().isEmpty() && !request.clientEncrypted()) {
            passwordHash = passwordEncoder.encode(request.password());
        }

        Snippet snippet = Snippet.builder()
                .snippetId(snippetId)
                .content(content)
                .language(validateLanguage(request.language()))
                .title(truncateString(request.title(), 255))
                .lineCount(lineCount)
                .charCount(charCount)
                .passwordHash(passwordHash)
                .maxDownloads(request.maxDownloads())
                .downloadCount(0)
                .viewCount(0)
                .uploadedAt(LocalDateTime.now())
                .expiresAt(expiresAt)
                .deleteToken(deleteToken)
                .clientEncrypted(request.clientEncrypted())
                .burnAfterReading(request.burnAfterReading())
                .discordUserId(request.discordUserId())
                .build();

        snippetRepository.save(snippet);
        log.info("Snippet created (ID: {}, burnAfterReading: {})", snippetId, snippet.isBurnAfterReading());
        analyticsService.record(AnalyticsEventType.SNIPPET_CREATE, (long) charCount, snippet.getLanguage());
        ClientSignals.upload(ClientSignals.UploadKind.PASTE, snippetId,
                request.clientEncrypted() ? ClientSignals.sizeFingerprint(charCount) : ClientSignals.textFingerprint(content),
                charCount);

        return new SnippetCreateResponse(true, "Snippet created successfully", snippetId, "/paste/" + snippetId, deleteToken);
    }

    @Transactional(readOnly = true)
    public SnippetInfoResponse getSnippetInfo(String snippetId) {
        SnippetInfoResponse cached = snippetInfoCache.getIfPresent(snippetId);
        if (cached != null) return cached;

        Optional<Snippet> optionalSnippet = snippetRepository.findBySnippetId(snippetId);

        if (optionalSnippet.isEmpty()) {
            return new SnippetInfoResponse(false, "Snippet not found", null, null, null, 0, 0, false, false, false, null, null);
        }

        Snippet snippet = optionalSnippet.get();

        if (snippet.isExpired()) {
            return new SnippetInfoResponse(false, "Snippet has expired", null, null, null, 0, 0, false, false, false, null, null);
        }

        if (snippet.hasReachedMaxDownloads()) {
            return new SnippetInfoResponse(false, "Maximum views reached", null, null, null, 0, 0, false, false, false, null, null);
        }

        Integer remainingDownloads = null;
        if (snippet.getMaxDownloads() != null) {
            remainingDownloads = snippet.getMaxDownloads() - snippet.getDownloadCount();
        }

        SnippetInfoResponse response = new SnippetInfoResponse(
                true,
                null,
                snippet.getSnippetId(),
                snippet.getTitle(),
                snippet.getLanguage(),
                snippet.getLineCount(),
                snippet.getCharCount(),
                snippet.isPasswordProtected(),
                snippet.isClientEncrypted(),
                snippet.isBurnAfterReading(),
                remainingDownloads,
                snippet.getExpiresAt()
        );
        snippetInfoCache.put(snippetId, response);
        return response;
    }

    @Transactional
    public SnippetContentResponse getSnippetContent(String snippetId, String password) {
        Optional<Snippet> optionalSnippet = snippetRepository.findBySnippetId(snippetId);

        if (optionalSnippet.isEmpty()) {
            return SnippetContentResponse.failure(ContentError.NOT_FOUND, "Snippet not found");
        }

        Snippet snippet = optionalSnippet.get();

        if (snippet.isExpired()) {
            return SnippetContentResponse.failure(ContentError.EXPIRED, "Snippet has expired");
        }

        if (snippet.hasReachedMaxDownloads()) {
            return SnippetContentResponse.failure(ContentError.MAX_VIEWS, "Maximum views reached");
        }

        // Check password for server-side protected snippets
        if (snippet.isPasswordProtected() && !snippet.isClientEncrypted()) {
            if (password == null || password.isEmpty()) {
                return SnippetContentResponse.failure(ContentError.PASSWORD_REQUIRED, "Password required");
            }
            if (password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES
                    || !passwordEncoder.matches(password, snippet.getPasswordHash())) {
                return SnippetContentResponse.failure(ContentError.INVALID_PASSWORD, "Invalid password");
            }
        }

        // Claim this view in one statement. The checks above are only the fast path: several
        // requests can pass them together, and the database decides which of them still fit
        // under the limit, or which single one gets a burn-after-reading snippet.
        log.info("Snippet content request (ID: {}, burnAfterReading: {})", snippetId, snippet.isBurnAfterReading());
        int charCount = snippet.getCharCount();
        if (snippet.isBurnAfterReading()) {
            if (snippetRepository.deleteClaiming(snippetId) == 0) {
                return SnippetContentResponse.failure(ContentError.NOT_FOUND, "Snippet not found");
            }
            analyticsService.record(AnalyticsEventType.SNIPPET_EXPIRE, (long) charCount, "burn");
            log.info("Burn-after-reading snippet deleted (ID: {})", snippetId);
        } else if (snippetRepository.recordContentAccess(snippetId) == 0) {
            return SnippetContentResponse.failure(ContentError.MAX_VIEWS, "Maximum views reached");
        }
        // Drop the cached info so the next lookup sees the new count
        snippetInfoCache.invalidate(snippetId);

        analyticsService.record(AnalyticsEventType.SNIPPET_VIEW, (long) charCount, snippet.getLanguage());

        return new SnippetContentResponse(
                true,
                null,
                snippet.getContent(),
                snippet.getLanguage(),
                snippet.getTitle(),
                snippet.getLineCount(),
                charCount,
                null
        );
    }

    @Transactional
    public boolean deleteByToken(String snippetId, String token) {
        snippetInfoCache.invalidate(snippetId);
        Optional<Snippet> optionalSnippet = snippetRepository.findBySnippetId(snippetId);

        if (optionalSnippet.isEmpty()) {
            return false;
        }

        Snippet snippet = optionalSnippet.get();
        String storedToken = snippet.getDeleteToken();

        // If token is null, this is a force delete (e.g., from brute force protection)
        if (token == null) {
            snippetRepository.delete(snippet);
            analyticsService.record(AnalyticsEventType.SNIPPET_DELETE,
                    (long) snippet.getCharCount(), "admin");
            log.info("Snippet force deleted (ID: {})", snippetId);
            return true;
        }

        // Constant-time comparison to prevent timing attacks
        if (!SecureTokenUtil.constantTimeEquals(storedToken, token)) {
            return false;
        }

        snippetRepository.delete(snippet);
        analyticsService.record(AnalyticsEventType.SNIPPET_DELETE,
                (long) snippet.getCharCount(), "owner-token");
        log.info("Snippet deleted by owner (ID: {})", snippetId);
        return true;
    }

    @Transactional
    public void cleanupExpiredSnippets() {
        LocalDateTime now = LocalDateTime.now();

        // Read the doomed rows before deleting them: the batch delete returns a count,
        // and a count cannot say how many characters were freed or in which languages.
        // Same time value for both statements, so a snippet cannot slip between them.
        recordExpiries(snippetRepository.findExpiredSnippetRefs(now), "ttl");
        int expiredCount = snippetRepository.deleteExpiredSnippets(now);
        if (expiredCount > 0) {
            log.info("Batch deleted {} expired snippets", expiredCount);
        }

        recordExpiries(snippetRepository.findSnippetRefsReachedMaxViews(), "view-limit");
        int maxViewCount = snippetRepository.deleteSnippetsReachedMaxDownloads();
        if (maxViewCount > 0) {
            log.info("Batch deleted {} snippets that reached max views", maxViewCount);
        }

        // Invalidate entire cache after bulk deletions — individual IDs aren't returned by bulk delete
        if (expiredCount > 0 || maxViewCount > 0) {
            snippetInfoCache.invalidateAll();
        }
    }


    private void recordExpiries(List<SnippetRepository.ExpiringSnippet> refs, String reason) {
        for (SnippetRepository.ExpiringSnippet ref : refs) {
            Integer chars = ref.getCharCount();
            analyticsService.record(AnalyticsEventType.SNIPPET_EXPIRE,
                    chars == null ? null : chars.longValue(), reason);
        }
    }

    private int countLines(String content) {
        if (content == null || content.isEmpty()) return 0;
        int lines = 1;
        for (int i = 0; i < content.length(); i++) {
            if (content.charAt(i) == '\n') lines++;
        }
        return lines;
    }

    private String truncateString(String str, int maxLength) {
        if (str == null) return null;
        if (str.length() <= maxLength) return str;
        return str.substring(0, maxLength);
    }


    /**
     * Validates and normalizes the language parameter against the whitelist.
     * Returns "plain" if the language is null, empty, or not in the whitelist.
     */
    private String validateLanguage(String language) {
        if (language == null || language.isEmpty()) {
            return "plain";
        }
        String normalized = language.trim().toLowerCase();
        if (VALID_LANGUAGES.contains(normalized)) {
            return normalized;
        }
        // Log unexpected language values for monitoring
        log.debug("Unknown language requested: {}, defaulting to plain", language);
        return "plain";
    }
}
