package cc.tmp0.console;

import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class StatsCommand {

    private final UploadedFileRepository fileRepository;
    private final SnippetRepository snippetRepository;

    @Command(name = "stats", group = "Server", description = "Show server statistics overview")
    public String serverStats() {
        long fileCount = fileRepository.count();
        long snippetCount = snippetRepository.countActiveSnippets();
        Long storageUsedBytes = fileRepository.getTotalStorageUsed();
        Long snippetChars = snippetRepository.getTotalStorageUsed();

        var sb = new StringBuilder();
        sb.append(header("tmp0.cc Server Stats"));
        sb.append(keyValue("Files:", bold(String.format("%,d", fileCount)), 16));
        sb.append(keyValue("Snippets:", bold(String.format("%,d", snippetCount)), 16));
        sb.append("\n");
        sb.append(subheader("Storage"));
        sb.append(keyValue("File Storage:", formatBytes(storageUsedBytes != null ? storageUsedBytes : 0), 16));
        sb.append(keyValue("Snippet Chars:", String.format("%,d", snippetChars != null ? snippetChars : 0), 16));
        sb.append("\n");
        sb.append(dim("  " + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"))));
        sb.append("\n");

        return sb.toString();
    }
}
