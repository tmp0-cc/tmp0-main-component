package cc.tmp0.console;

import cc.tmp0.entity.Snippet;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.service.SnippetService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class SnippetsCommand {

    private final SnippetRepository snippetRepository;
    private final SnippetService snippetService;

    @Command(name = {"snippets", "list"}, description = "List active snippets", group = "Files")
    public String snippetsList(@Option(longName = "limit", shortName = 'n', defaultValue = "20", description = "Max number of snippets to show") int limit) {
        var page = snippetRepository.findAll(PageRequest.of(0, Math.min(limit, 100), Sort.by(Sort.Direction.DESC, "uploadedAt")));
        List<Snippet> snippets = page.getContent();

        if (snippets.isEmpty()) {
            return info("No snippets found.");
        }

        var sb = new StringBuilder();
        sb.append(header("Snippets"));
        sb.append(tableHeader("%-12s %-10s %5s %5s  %-11s %-7s  %s",
                "ID", "Language", "Lines", "Views", "Uploaded", "Expires", "Title, flags"));

        LocalDateTime now = LocalDateTime.now();
        for (Snippet s : snippets) {
            sb.append(tableRow(left(cyan(s.getSnippetId()), 12) + " " + left(truncate(s.getLanguage(), 10), 10) + " "
                            + String.format("%5d %5d  ", s.getLineCount(), s.getViewCount())
                            + dim(shortDate(s.getUploadedAt())) + " " + left(dim(timeLeft(now, s.getExpiresAt())), 7) + "  ",
                    s.getTitle() != null ? s.getTitle() : "(untitled)", buildSnippetFlags(s)));
        }

        sb.append(tableFooter(String.format("Showing %d of %d total snippets", snippets.size(), page.getTotalElements())));
        return sb.toString();
    }

    @Command(name = {"snippets", "delete"}, description = "Delete a snippet by ID (admin)", group = "Files")
    public String snippetsDelete(@Option(longName = "id", completionProvider = "snippetIdCompletion", shortName = 'i', required = true, description = "Snippet ID to delete") String snippetId) {
        var snippet = snippetRepository.findBySnippetId(snippetId);
        if (snippet.isEmpty()) {
            return error("Snippet not found: " + snippetId);
        }

        boolean deleted = snippetService.deleteByToken(snippetId, null);
        if (deleted) {
            return success("Deleted snippet " + snippetId + " (" + snippet.get().getLanguage() + ")");
        }
        return error("Failed to delete snippet: " + snippetId);
    }

    private String buildSnippetFlags(Snippet s) {
        var flags = new StringBuilder();
        if (s.isClientEncrypted()) flags.append(colorizeFlag("E2EE")).append(" ");
        else if (s.isPasswordProtected()) flags.append(colorizeFlag("PW")).append(" ");
        if (s.isBurnAfterReading()) flags.append(colorizeFlag("BURN")).append(" ");
        return flags.toString().strip(); // trim() would cut off the first colour sequence
    }
}
