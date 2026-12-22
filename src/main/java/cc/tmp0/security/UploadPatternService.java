package cc.tmp0.security;

import cc.tmp0.dto.UploadRequest;
import cc.tmp0.util.ExpiresParamMapper;
import cc.tmp0.util.SecureTokenUtil;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.multipart.MultipartFile;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * Upload patterns the team blocks, kept in {@code upload-patterns.json} in the data directory.
 *
 * <p>A pattern describes how a client uploads (file name, User-Agent, options, kind of
 * content), not what it uploads: content that differs every time, such as stolen data in a
 * password-protected ZIP, never repeats a hash the blocklist could catch. An upload is refused
 * when it meets every criterion a pattern sets; criteria left empty match anything.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class UploadPatternService {

    private static final String FILE_NAME = "upload-patterns.json";

    /** How far into a ZIP to look for an encrypted entry, past a few unencrypted folder entries. */
    private static final int ZIP_HEAD_BYTES = 64 * 1024;

    /**
     * From the abuse report of 2026-12-11: a fake "Finder.app" macOS backdoor uploads stolen
     * data as an encrypted archive.zip through the API with these options and this User-Agent.
     */
    static final UploadPattern FIRST_PATTERN = new UploadPattern("finder-app-1",
            "macOS backdoor \"Finder.app\" sending stolen data (abuse report 2026-12-11)",
            "archive.zip",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
            1, "1d", true, "abuse report", LocalDateTime.of(2026, 12, 11, 12, 0));

    /**
     * One pattern. Null criteria (and {@code encryptedZip} false) match any upload.
     *
     * @param expires canonical storage-time code, such as "1d"
     */
    public record UploadPattern(String id, String name, String fileName, String userAgent,
                                Integer maxDownloads, String expires, boolean encryptedZip,
                                String createdBy, LocalDateTime createdAt) {

        /** True when the upload meets every criterion set; the content is read last and only if needed. */
        boolean matches(String uploadFileName, String uploadUserAgent, Integer uploadMaxDownloads,
                        String storageTime, Supplier<byte[]> head) {
            return (fileName == null || fileName.equalsIgnoreCase(uploadFileName))
                    && (userAgent == null || userAgent.equals(uploadUserAgent))
                    && (maxDownloads == null || maxDownloads.equals(uploadMaxDownloads))
                    && (expires == null || expires.equals(ExpiresParamMapper.map(storageTime, null)))
                    && (!encryptedZip || isEncryptedZip(head.get()));
        }
    }

    /** A pattern with what it has refused since the last start. */
    public record Listed(UploadPattern pattern, long blocked, LocalDateTime lastBlocked) {
    }

    private record Hits(long count, LocalDateTime last) {
    }

    private final ObjectMapper objectMapper;

    @Value("${storage.upload-dir:./data/uploads}")
    private String uploadDir;

    private Path path;
    // Replaced, never mutated: uploads read it without a lock
    private volatile List<UploadPattern> patterns = List.of();
    private final Map<String, Hits> hits = new ConcurrentHashMap<>();

    @PostConstruct
    void init() {
        // Next to blocklist.txt, in the data directory: the startup cleanup empties only uploads and chunks
        Path dataDir = Path.of(uploadDir).getParent();
        path = (dataDir != null ? dataDir : Path.of("./data")).resolve(FILE_NAME);
        try {
            if (Files.exists(path)) {
                patterns = List.of(objectMapper.readValue(Files.readString(path), UploadPattern[].class));
            } else {
                // Only a missing file gets the first pattern: once deleted in the panel, it stays deleted
                save(List.of(FIRST_PATTERN));
            }
        } catch (IOException | UncheckedIOException | JacksonException e) {
            // Fail closed, like the hash blocklist: running on without them would let every pattern through
            throw new IllegalStateException("Could not read the upload patterns at " + path, e);
        }
        log.info("Upload patterns: {} active, kept in {}", patterns.size(), path);
    }

    /** The first pattern the upload matches, counted as a hit; empty when none does. */
    public Optional<UploadPattern> match(MultipartFile file, UploadRequest request) {
        List<UploadPattern> current = patterns;
        if (current.isEmpty()) {
            return Optional.empty();
        }
        String userAgent = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest().getHeader("User-Agent") : null;
        for (UploadPattern pattern : current) {
            if (pattern.matches(file.getOriginalFilename(), userAgent, request.getMaxDownloads(),
                    request.getStorageTime(), () -> head(file))) {
                hits.merge(pattern.id(), new Hits(1, LocalDateTime.now()),
                        (before, now) -> new Hits(before.count() + 1, now.last()));
                return Optional.of(pattern);
            }
        }
        return Optional.empty();
    }

    public List<Listed> list() {
        return patterns.stream().map(pattern -> {
            Hits h = hits.get(pattern.id());
            return new Listed(pattern, h != null ? h.count() : 0, h != null ? h.last() : null);
        }).toList();
    }

    /** Validates what a team member entered and stores it as a new pattern. */
    public synchronized UploadPattern add(String name, String fileName, String userAgent, Integer maxDownloads,
                                          String expires, boolean encryptedZip, String by) {
        String cleanName = clean(name, 120, "name");
        if (cleanName == null) {
            throw new IllegalArgumentException("Give the pattern a name.");
        }
        String cleanFileName = clean(fileName, 255, "file name");
        String cleanUserAgent = clean(userAgent, 512, "User-Agent");
        if (maxDownloads != null && maxDownloads < 1) {
            throw new IllegalArgumentException("The download limit must be at least 1.");
        }
        String cleanExpires = null;
        if (expires != null && !expires.isBlank()) {
            cleanExpires = ExpiresParamMapper.map(expires.strip(), null);
            if (cleanExpires == null) {
                throw new IllegalArgumentException("Unknown expiry: " + expires.strip());
            }
        }
        if (cleanFileName == null && cleanUserAgent == null && maxDownloads == null && cleanExpires == null
                && !encryptedZip) {
            throw new IllegalArgumentException("Set at least one criterion; an empty pattern would block every upload.");
        }

        UploadPattern pattern = new UploadPattern(SecureTokenUtil.generateId(), cleanName, cleanFileName,
                cleanUserAgent, maxDownloads, cleanExpires, encryptedZip, by, LocalDateTime.now());
        List<UploadPattern> updated = new ArrayList<>(patterns);
        updated.add(pattern);
        save(updated);
        log.info("Upload pattern '{}' added by {}", pattern.name(), by);
        return pattern;
    }

    /** False when no pattern has this id (any more). */
    public synchronized boolean remove(String id, String by) {
        List<UploadPattern> updated = patterns.stream().filter(p -> !p.id().equals(id)).toList();
        if (updated.size() == patterns.size()) {
            return false;
        }
        save(updated);
        hits.remove(id);
        log.info("Upload pattern {} removed by {}", id, by);
        return true;
    }

    /**
     * True for a ZIP with an encrypted entry near its start. Bit 0 of a local header's flags
     * marks encryption, ZipCrypto and AES alike. The first entries may be unencrypted folders,
     * so every local header in the head counts, not only the first.
     */
    static boolean isEncryptedZip(byte[] head) {
        if (!isLocalHeader(head, 0)) {
            return false;
        }
        // shortcut: a stray "PK\3\4" inside compressed data counts too; harmless next to a pattern's other criteria
        for (int at = 0; at + 6 < head.length; at++) {
            if (isLocalHeader(head, at) && (head[at + 6] & 1) != 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean isLocalHeader(byte[] bytes, int at) {
        return at + 3 < bytes.length
                && bytes[at] == 'P' && bytes[at + 1] == 'K' && bytes[at + 2] == 3 && bytes[at + 3] == 4;
    }

    private static byte[] head(MultipartFile file) {
        try (InputStream in = file.getInputStream()) {
            return in.readNBytes(ZIP_HEAD_BYTES);
        } catch (IOException e) {
            // Unreadable here means unreadable when it is stored, which refuses it anyway
            return new byte[0];
        }
    }

    private static String clean(String value, int maxLength, String what) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String stripped = value.strip();
        if (stripped.length() > maxLength) {
            throw new IllegalArgumentException("The " + what + " is longer than " + maxLength + " characters.");
        }
        return stripped;
    }

    /** Writes the file first, then publishes the list: what uploads are checked against is always on disk. */
    private void save(List<UploadPattern> updated) {
        try {
            Files.createDirectories(path.getParent());
            Path temp = path.resolveSibling(FILE_NAME + ".tmp");
            Files.writeString(temp, objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(updated));
            Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not save the upload patterns to " + path, e);
        }
        patterns = List.copyOf(updated);
    }
}
