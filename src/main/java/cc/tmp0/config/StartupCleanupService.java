package cc.tmp0.config;

import cc.tmp0.repository.DiscordUserRepository;
import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.service.BlobStore;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;

@Service
@RequiredArgsConstructor
@Slf4j
public class StartupCleanupService {

    private final UploadedFileRepository fileRepository;
    private final SnippetRepository snippetRepository;
    private final DiscordUserRepository discordUserRepository;
    private final PlatformTransactionManager transactionManager;
    private final BlobStore blobStore;

    @Value("${storage.upload-dir:./data/uploads}")
    private String uploadDir;

    @Value("${storage.chunks-dir:./data/chunks}")
    private String chunksDir;

    @PostConstruct
    public void cleanupOnStartup() {
        log.info("=== STARTUP CLEANUP INITIATED ===");

        // An @Transactional annotation would be silently ignored here: @PostConstruct
        // runs on the raw bean before the transactional proxy exists. Drive the
        // transaction explicitly so both deletes commit or roll back together.
        new TransactionTemplate(transactionManager).executeWithoutResult(tx -> {
            long fileCount = fileRepository.count();
            fileRepository.deleteAllInBatch();
            log.info("Deleted {} file records from database", fileCount);

            long snippetCount = snippetRepository.count();
            snippetRepository.deleteAllInBatch();
            log.info("Deleted {} snippet records from database", snippetCount);

            // Accounts are kept; what earlier versions stored about them beyond the hash is not
            int avatars = discordUserRepository.clearStoredAvatarUrls();
            if (avatars > 0) {
                log.info("Removed {} stored avatar addresses (they contained raw Discord IDs)", avatars);
            }
        });

        // Wipe both storage trees. Every record is gone, so anything left on disk is dead
        // weight — including the .tmp decryption scratch directory and abandoned chunk
        // sessions, which the previous sweep skipped because it only removed regular
        // files sitting directly in the upload directory.
        wipe("upload", uploadDir);
        wipe("chunks", chunksDir);
        // A bucket that cannot be listed fails the start here, rather than every upload later
        log.info("Deleted {} files from {}", blobStore.deleteAll(), blobStore.location());

        log.info("=== STARTUP CLEANUP COMPLETED ===");
    }

    /** Empties one storage directory, creating it if it does not exist yet. */
    private void wipe(String label, String dir) {
        Path path = Path.of(dir).toAbsolutePath().normalize();

        if (Files.exists(path)) {
            int deleted = deleteDirectoryContents(path);
            log.info("Deleted {} files from {} directory", deleted, label);
            return;
        }
        try {
            Files.createDirectories(path);
            log.info("Created {} directory: {}", label, path);
        } catch (IOException e) {
            log.error("Failed to create {} directory", label, e);
        }
    }

    /**
     * Recursively deletes everything below {@code root}, keeping {@code root} itself.
     * Files are already encrypted at rest, so a plain delete is enough here.
     *
     * @return number of files removed
     */
    private int deleteDirectoryContents(Path root) {
        int[] deleted = {0};
        try {
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    try {
                        Files.deleteIfExists(file);
                        deleted[0]++;
                    } catch (IOException e) {
                        log.warn("Failed to delete {}: {}", file.getFileName(), e.getMessage());
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    log.warn("Could not access {} during cleanup: {}", file.getFileName(), exc.getMessage());
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path dir, IOException exc) {
                    if (!dir.equals(root)) {
                        try {
                            Files.deleteIfExists(dir);
                        } catch (IOException e) {
                            log.warn("Failed to delete directory {}: {}", dir.getFileName(), e.getMessage());
                        }
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException e) {
            log.error("Error during file cleanup", e);
        }
        return deleted[0];
    }
}
