package cc.tmp0.controller;

import cc.tmp0.entity.Snippet;
import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.security.DiscordIdHasher;
import cc.tmp0.service.DiscordOAuthService;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.service.SnippetService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import java.security.Principal;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.function.Function;
import java.util.function.Supplier;

@Controller
@RequiredArgsConstructor
@Slf4j
public class DashboardController {

    private final DiscordOAuthService discordOAuthService;
    private final DiscordIdHasher discordIdHasher;
    private final UploadedFileRepository uploadedFileRepository;
    private final SnippetRepository snippetRepository;
    private final FileStorageService fileStorageService;
    private final SnippetService snippetService;
    private final Executor taskExecutor;

    @GetMapping("/dashboard")
    public String dashboard(Principal principal, Model model) {
        String hashedId = discordIdHasher.getHashedDiscordId(principal);
        if (hashedId == null) {
            return "redirect:/";
        }

        var discordUser = discordOAuthService.findByHashedDiscordId(hashedId);
        if (discordUser.isEmpty()) {
            return "redirect:/";
        }

        model.addAttribute("discordUser", discordUser.get());
        model.addAttribute("avatarUrl", DiscordOAuthService.avatarUrl(principal));

        // Both queries run in parallel on the virtual thread executor
        var uploadsFuture = CompletableFuture.supplyAsync(
                () -> uploadedFileRepository.findByDiscordUserId(hashedId), taskExecutor);
        var snippetsFuture = CompletableFuture.supplyAsync(
                () -> snippetRepository.findByDiscordUserId(hashedId), taskExecutor);
        CompletableFuture.allOf(uploadsFuture, snippetsFuture).join();

        List<UploadedFile> uploads = uploadsFuture.resultNow().stream().filter(f -> !f.isExpired()).toList();
        List<Snippet> snippets = snippetsFuture.resultNow().stream().filter(s -> !s.isExpired()).toList();

        model.addAttribute("uploads", uploads);
        model.addAttribute("snippets", snippets);
        model.addAttribute("hasContent", !uploads.isEmpty() || !snippets.isEmpty());

        // Statistics — single pass per collection
        long totalStorage = 0, downloads = 0, views = 0;
        for (var f : uploads) {
            totalStorage += f.getFileSize();
            downloads += f.getDownloadCount();
            views += f.getViewCount();
        }
        for (var s : snippets) {
            downloads += s.getDownloadCount();
            views += s.getViewCount();
        }

        model.addAttribute("totalStorage", totalStorage);
        model.addAttribute("totalDownloads", downloads);
        model.addAttribute("totalViews", views);
        model.addAttribute("totalItems", uploads.size() + snippets.size());

        return "dashboard";
    }

    @GetMapping("/login/discord")
    public String loginPage(Principal principal) {
        if (principal instanceof OAuth2AuthenticationToken) {
            return "redirect:/dashboard";
        }
        return "redirect:/oauth2/authorization/discord";
    }

    @PostMapping("/account/delete")
    @ResponseBody
    @Transactional
    public ResponseEntity<?> deleteAccount(Principal principal) {
        String hashedId = discordIdHasher.getHashedDiscordId(principal);
        if (hashedId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Not authenticated"));
        }

        // Unlink content from this user (content remains, just unlinked)
        uploadedFileRepository.unlinkDiscordUser(hashedId);
        snippetRepository.unlinkDiscordUser(hashedId);

        discordOAuthService.deleteAccount(DiscordOAuthService.getDiscordId(principal));
        log.info("Discord account deleted");

        return ResponseEntity.ok(Map.of("success", true, "message", "Account deleted successfully"));
    }

    /**
     * Delete a specific item owned by the authenticated user.
     *
     * <p>No transaction around it: the delete runs in one of its own and writes the
     * transparency log in another, and holding a third connection open across both would
     * only take it away from the pool.
     */
    @PostMapping("/dashboard/delete/{type}/{id}")
    @ResponseBody
    public ResponseEntity<?> deleteItem(Principal principal,
                                        @PathVariable String type,
                                        @PathVariable String id) {
        String hashedId = discordIdHasher.getHashedDiscordId(principal);
        if (hashedId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Not authenticated"));
        }

        boolean deleted = switch (type) {
            case "file" -> deleteOwned(hashedId,
                    () -> uploadedFileRepository.findByFileId(id),
                    UploadedFile::getDiscordUserId,
                    f -> fileStorageService.deleteFile(id));
            case "snippet" -> deleteOwned(hashedId,
                    () -> snippetRepository.findBySnippetId(id),
                    Snippet::getDiscordUserId,
                    s -> snippetService.deleteByToken(id, null));
            default -> false;
        };

        if (deleted) {
            return ResponseEntity.ok(Map.of("success", true));
        }
        return ResponseEntity.badRequest().body(Map.of("error", "Item not found or not owned by you"));
    }

    /**
     * Export all user data as JSON.
     */
    @GetMapping("/dashboard/export")
    @ResponseBody
    public ResponseEntity<?> exportData(Principal principal) {
        String hashedId = discordIdHasher.getHashedDiscordId(principal);
        if (hashedId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Not authenticated"));
        }

        var discordUser = discordOAuthService.findByHashedDiscordId(hashedId);
        if (discordUser.isEmpty()) {
            return ResponseEntity.status(404).body(Map.of("error", "User not found"));
        }

        var user = discordUser.get();
        DateTimeFormatter fmt = DateTimeFormatter.ISO_LOCAL_DATE_TIME;

        List<UploadedFile> uploads = uploadedFileRepository.findByDiscordUserId(hashedId)
                .stream().filter(f -> !f.isExpired()).toList();
        List<Snippet> snippets = snippetRepository.findByDiscordUserId(hashedId)
                .stream().filter(s -> !s.isExpired()).toList();

        Map<String, Object> account = new LinkedHashMap<>();
        account.put("username", user.getUsername());
        account.put("createdAt", fmt.format(user.getCreatedAt()));
        if (user.getLastLoginAt() != null) {
            account.put("lastLoginAt", fmt.format(user.getLastLoginAt()));
        }

        Map<String, Object> exportData = new LinkedHashMap<>();
        exportData.put("exportedAt", fmt.format(LocalDateTime.now()));
        exportData.put("account", account);

        exportData.put("uploads", uploads.stream().map(f -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("fileId", f.getFileId());
            m.put("originalFileName", f.getOriginalFileName());
            m.put("fileSize", f.getFileSize());
            m.put("contentType", f.getContentType());
            m.put("downloadCount", f.getDownloadCount());
            m.put("viewCount", f.getViewCount());
            m.put("uploadedAt", fmt.format(f.getUploadedAt()));
            m.put("expiresAt", fmt.format(f.getExpiresAt()));
            m.put("deleteToken", f.getDeleteToken());
            m.put("encrypted", f.isClientEncrypted());
            m.put("burnAfterReading", f.isBurnAfterReading());
            if (f.getNote() != null) m.put("note", f.getNote());
            return m;
        }).toList());

        exportData.put("snippets", snippets.stream().map(s -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("snippetId", s.getSnippetId());
            m.put("title", s.getTitle());
            m.put("language", s.getLanguage());
            m.put("lineCount", s.getLineCount());
            m.put("charCount", s.getCharCount());
            m.put("viewCount", s.getViewCount());
            m.put("uploadedAt", fmt.format(s.getUploadedAt()));
            m.put("expiresAt", fmt.format(s.getExpiresAt()));
            m.put("deleteToken", s.getDeleteToken());
            m.put("encrypted", s.isClientEncrypted());
            return m;
        }).toList());

        return ResponseEntity.ok()
                .header("Content-Disposition", "attachment; filename=\"tmp0cc-export.json\"")
                .header("Content-Type", "application/json")
                .body(exportData);
    }

    /** Generic ownership-verified delete: find entity, check owner, then delete. */
    private <T> boolean deleteOwned(String hashedId, Supplier<Optional<T>> finder,
                                    Function<T, String> ownerExtractor, Function<T, Boolean> deleter) {
        return finder.get()
                .filter(entity -> hashedId.equals(ownerExtractor.apply(entity)))
                .map(deleter)
                .orElse(false);
    }
}
