package cc.tmp0.controller;

import cc.tmp0.dto.FileInfoResponse;
import cc.tmp0.security.DownloadBruteForceService;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.BlogService;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.service.SnippetService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;

import cc.tmp0.util.InputSanitizer;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import cc.tmp0.util.TurnCredentials;

@Controller
@RequiredArgsConstructor
public class PageController {

    private static final ZoneId BLOG_ZONE = ZoneId.of("Europe/Berlin");
    private static final int NEW_POST_DAYS = 14;

    private final FileStorageService fileStorageService;
    private final SnippetService snippetService;
    private final BlogService blogService;
    private final RateLimiterService rateLimiterService;
    private final DownloadBruteForceService downloadBruteForceService;

    // TURN relay for WebRTC transfers behind symmetric NATs; optional.
    @Value("${app.turn.url:}")
    private String turnUrl;

    @Value("${app.turn.username:}")
    private String turnUsername;

    @Value("${app.turn.credential:}")
    private String turnCredential;

    /** coturn's static-auth-secret. With it, every page view gets credentials of its own that expire. */
    @Value("${app.turn.shared-secret:}")
    private String turnSharedSecret;

    /** A room lives ten minutes; an hour leaves room for a slow start and a long transfer. */
    private static final Duration TURN_CREDENTIAL_LIFETIME = Duration.ofHours(1);

    @GetMapping("/")
    public String home(Model model) {
        // The newest published post is pinned under the buttons; "New" for the first two weeks
        blogService.published().stream().findFirst().ifPresent(post -> {
            model.addAttribute("latestPost", post);
            model.addAttribute("latestPostIsNew",
                    !post.date().isBefore(LocalDate.now(BLOG_ZONE).minusDays(NEW_POST_DAYS)));
        });
        return "index";
    }

    @GetMapping("/verify")
    public String verifyPage() {
        return "verify";
    }

    @GetMapping("/d/{fileId}")
    public String downloadPage(@PathVariable String fileId, Model model, HttpServletRequest request) {
        String clientIp = IpUtils.getClientIp(request);

        // Check if IP is blocked due to too many failed attempts
        if (downloadBruteForceService.isBlocked(clientIp)) {
            long remainingSeconds = downloadBruteForceService.getBlockRemainingSeconds(clientIp);
            model.addAttribute("reason", "Too many failed attempts. Please try again in " +
                    (remainingSeconds / 60 + 1) + " minutes.");
            return "blocked";
        }

        // Validate fileId format (12 chars alphanumeric)
        if (!isValidFileId(fileId)) {
            String intended = withoutTrailingMarks(fileId);
            if (intended != null) {
                return "redirect:/d/" + intended;
            }
            downloadBruteForceService.recordFailedAttempt(clientIp);
            // Said on the page itself: sent to the start page without a word, as before, a
            // recipient could not tell that the link was the problem
            model.addAttribute("fileId", "");
            model.addAttribute("fileInfo", FileInfoResponse.builder().available(false).message(BROKEN_LINK).build());
            model.addAttribute("isPreviewableImage", false);
            return "download";
        }

        FileInfoResponse info = fileStorageService.getFileInfo(fileId);

        // If file doesn't exist, record as failed attempt (potential link guessing)
        if (!info.isAvailable()) {
            // Only count as failed attempt if file truly doesn't exist (not expired/max downloads)
            String message = info.getMessage();
            if (message != null && message.contains("not found")) {
                downloadBruteForceService.recordFailedAttempt(clientIp);
            }
        } else {
            // Successful access - clear any previous failed attempts
            downloadBruteForceService.clearAttempts(clientIp);

            // Rate limit view count increments to prevent manipulation
            if (rateLimiterService.isFileInfoAllowed(clientIp)) {
                fileStorageService.incrementViewCount(fileId);
            }
        }

        model.addAttribute("fileId", fileId);
        model.addAttribute("fileInfo", info);

        // Cache previewable checks — each is a Set.contains() but called on every download page load
        boolean contentTypePreviewable = InputSanitizer.isPreviewableImageType(info.getContentType());
        boolean isPreviewableImage = info.isAvailable() &&
                !info.isPasswordRequired() &&
                !info.isClientEncrypted() &&
                !info.isBurnAfterReading() &&
                info.getMaxDownloads() == null &&
                (contentTypePreviewable || InputSanitizer.isPreviewableImageType(info.getDetectedMimeType()));
        model.addAttribute("isPreviewableImage", isPreviewableImage);

        String imageMimeType = contentTypePreviewable ? info.getContentType() : info.getDetectedMimeType();
        model.addAttribute("imageMimeType", imageMimeType);

        return "download";
    }

    // ==================== P2P Transfer ====================

    @GetMapping("/transfer")
    public String transferPage(Model model) {
        model.addAttribute("turnUrl", turnUrl);
        if (!turnUrl.isBlank() && !turnSharedSecret.isBlank()) {
            // What is written into a page can be read by anyone, so it is only good for an hour
            TurnCredentials.Credential credential =
                    TurnCredentials.ephemeral(turnSharedSecret.strip(), Instant.now(), TURN_CREDENTIAL_LIFETIME);
            model.addAttribute("turnUsername", credential.username());
            model.addAttribute("turnCredential", credential.password());
        } else {
            model.addAttribute("turnUsername", turnUsername);
            model.addAttribute("turnCredential", turnCredential);
        }
        return "transfer";
    }

    private boolean isValidFileId(String fileId) {
        return SecureTokenUtil.isValidAlphanumericId(fileId, ID_LENGTH);
    }

    private static final int ID_LENGTH = 12;

    private static final String BROKEN_LINK = "This link is incomplete or mistyped. Ask the sender to send it again.";

    /**
     * The id a link was meant to have, when a chat program or mail client took the punctuation
     * after it for part of the address: "tmp0.cc/d/AbC123xyz456." at the end of a sentence, or
     * "…456)" in brackets. Null when the id is wrong in any other way.
     */
    static String withoutTrailingMarks(String id) {
        if (id == null || id.length() <= ID_LENGTH) {
            return null;
        }
        String head = id.substring(0, ID_LENGTH);
        boolean onlyMarksAfter = id.chars().skip(ID_LENGTH).noneMatch(Character::isLetterOrDigit);
        return onlyMarksAfter && SecureTokenUtil.isValidAlphanumericId(head, ID_LENGTH) ? head : null;
    }

    @GetMapping("/delete/{fileId}")
    public String deletePage(@PathVariable String fileId, Model model) {
        // Validate fileId format (12 chars alphanumeric)
        if (!isValidFileId(fileId)) {
            return "redirect:/";
        }

        // Check if file exists
        var fileInfo = fileStorageService.getFileInfo(fileId);
        if (!fileInfo.isAvailable()) {
            model.addAttribute("fileId", fileId);
            model.addAttribute("notFound", true);
            model.addAttribute("message", fileInfo.getMessage());
            return "delete";
        }

        model.addAttribute("fileId", fileId);
        model.addAttribute("notFound", false);
        return "delete";
    }

    // ==================== Paste / Code Snippets ====================

    @GetMapping("/paste")
    public String pasteEditorPage() {
        return "paste";
    }

    @GetMapping("/paste/{snippetId}")
    public String pasteViewPage(@PathVariable String snippetId, Model model, HttpServletRequest request) {
        String clientIp = IpUtils.getClientIp(request);

        // Check if IP is blocked
        if (downloadBruteForceService.isBlocked(clientIp)) {
            long remainingSeconds = downloadBruteForceService.getBlockRemainingSeconds(clientIp);
            model.addAttribute("reason", "Too many failed attempts. Please try again in " +
                    (remainingSeconds / 60 + 1) + " minutes.");
            return "blocked";
        }

        // Validate snippetId format (12 chars alphanumeric)
        if (!isValidFileId(snippetId)) {
            String intended = withoutTrailingMarks(snippetId);
            if (intended != null) {
                return "redirect:/paste/" + intended;
            }
            downloadBruteForceService.recordFailedAttempt(clientIp);
            model.addAttribute("snippetId", "");
            model.addAttribute("notFound", true);
            model.addAttribute("message", BROKEN_LINK);
            return "snippet";
        }

        var info = snippetService.getSnippetInfo(snippetId);

        if (!info.available()) {
            String message = info.message();
            if (message != null && message.contains("not found")) {
                downloadBruteForceService.recordFailedAttempt(clientIp);
            }
            model.addAttribute("notFound", true);
            model.addAttribute("message", message);
        } else {
            downloadBruteForceService.clearAttempts(clientIp);
            model.addAttribute("notFound", false);
            model.addAttribute("snippetInfo", info);
        }

        model.addAttribute("snippetId", snippetId);

        // Add individual attributes for OpenGraph/Discord link preview meta tags
        if (!model.containsAttribute("notFound") || !(boolean) model.getAttribute("notFound")) {
            var snippetData = (SnippetService.SnippetInfoResponse) model.getAttribute("snippetInfo");
            if (snippetData != null) {
                model.addAttribute("title", snippetData.title());
                model.addAttribute("language", snippetData.language());
                model.addAttribute("lineCount", snippetData.lineCount());
            }
        }

        return "snippet";
    }

    @GetMapping("/paste/{snippetId}/raw")
    public String pasteRawRedirect(@PathVariable String snippetId) {
        return "redirect:/api/snippet/" + snippetId + "/raw";
    }

    @GetMapping("/paste/{snippetId}/delete")
    public String pasteDeletePage(@PathVariable String snippetId, Model model) {
        if (!isValidFileId(snippetId)) {
            return "redirect:/paste";
        }

        var info = snippetService.getSnippetInfo(snippetId);
        if (!info.available()) {
            model.addAttribute("snippetId", snippetId);
            model.addAttribute("notFound", true);
            model.addAttribute("message", info.message());
            return "snippet-delete";
        }

        model.addAttribute("snippetId", snippetId);
        model.addAttribute("notFound", false);
        model.addAttribute("snippetInfo", info);
        return "snippet-delete";
    }

    // ---- Backward-compat redirects from old /s/* URLs ----

    @GetMapping("/s/{snippetId}")
    public String legacySnippetRedirect(@PathVariable String snippetId, HttpServletRequest request) {
        String query = request.getQueryString();
        String suffix = (query != null && !query.isEmpty()) ? "?" + query : "";
        return "redirect:/paste/" + snippetId + suffix;
    }

    @GetMapping("/s/{snippetId}/raw")
    public String legacySnippetRawRedirect(@PathVariable String snippetId) {
        return "redirect:/api/snippet/" + snippetId + "/raw";
    }

    @GetMapping("/s/{snippetId}/delete")
    public String legacySnippetDeleteRedirect(@PathVariable String snippetId, HttpServletRequest request) {
        String query = request.getQueryString();
        String suffix = (query != null && !query.isEmpty()) ? "?" + query : "";
        return "redirect:/paste/" + snippetId + "/delete" + suffix;
    }
}
