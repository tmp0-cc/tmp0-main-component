package cc.tmp0.console;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class StorageCommand {

    private final UploadedFileRepository fileRepository;
    private final SnippetRepository snippetRepository;
    private final StorageConfig storageConfig;
    private final cc.tmp0.service.BlobStore blobStore;

    @Command(name = {"storage", "info"}, group = "Server", description = "Show storage usage details")
    public String storageInfo() {
        long fileStorageUsed = fileRepository.getTotalStorageUsed();
        long fileCount = fileRepository.count();
        long storageLimit = storageConfig.getMaxTotalStorageBytes();
        long maxFileSize = storageConfig.getMaxFileSizeBytes();

        Long snippetChars = snippetRepository.getTotalStorageUsed();
        long snippetCount = snippetRepository.countActiveSnippets();

        double usagePercent = storageLimit > 0 ? (fileStorageUsed * 100.0 / storageLimit) : 0;

        var sb = new StringBuilder();
        sb.append(header("Storage Information"));

        sb.append(subheader("File Storage"));
        sb.append(keyValue("Used:", formatBytes(fileStorageUsed), 14));
        sb.append(keyValue("Limit:", formatBytes(storageLimit), 14));
        sb.append(keyValue("Usage:", progressBar(usagePercent, 30), 14));
        sb.append(keyValue("Files:", String.format("%,d", fileCount), 14));
        sb.append(keyValue("Max File:", formatBytes(maxFileSize), 14));
        sb.append(keyValue("Stored in:", blobStore.location(), 14));
        sb.append("\n");

        sb.append(subheader("Snippet Storage"));
        sb.append(keyValue("Chars Used:", String.format("%,d", snippetChars != null ? snippetChars : 0), 14));
        sb.append(keyValue("Limit:", String.format("%,d", 100_000_000L), 14));
        sb.append(keyValue("Snippets:", String.format("%,d", snippetCount), 14));
        sb.append("\n");

        sb.append(subheader("Disk"));
        appendDiskInfo(sb, storageConfig.getUploadDir());

        return sb.toString();
    }

    private void appendDiskInfo(StringBuilder sb, String dir) {
        try {
            Path path = Path.of(dir).toAbsolutePath();
            if (Files.exists(path)) {
                FileStore store = Files.getFileStore(path);
                long total = store.getTotalSpace();
                long free = store.getUsableSpace();
                long used = total - free;
                double diskPercent = total > 0 ? (used * 100.0 / total) : 0;
                sb.append(keyValue("Total:", formatBytes(total), 14));
                sb.append(keyValue("Used:", formatBytes(used), 14));
                sb.append(keyValue("Free:", formatBytes(free), 14));
                sb.append(keyValue("Disk:", progressBar(diskPercent, 30), 14));
            } else {
                sb.append("  ").append(warn("Upload directory not found")).append("\n");
            }
        } catch (IOException e) {
            sb.append("  ").append(error("Unable to read disk info")).append("\n");
        }
    }
}
