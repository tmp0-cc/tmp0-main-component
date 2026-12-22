package cc.tmp0.security;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * The blocklist of SHA-256 hashes, backed by {@code blocklist.txt} in the data directory.
 *
 * The file is the source of truth: it is created at startup if missing, can be edited by
 * hand, and is reloaded automatically when it changes. Files with a listed hash are refused
 * on upload and can no longer be downloaded.
 */
@Service
@Slf4j
public class HashBlocklistService {

    private static final HexFormat HEX = HexFormat.of();
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final String FILE_NAME = "blocklist.txt";
    private static final String FILE_HEADER = """
            # tmp0.cc hash blocklist
            # Files with a listed SHA-256 are refused on upload and can no longer be downloaded.
            # Changes apply automatically, no restart needed.
            #
            # Format:  SHA256 | REASON | DATE
            # Example: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | Malware | 2026-11-04T15:30:00
            #
            # The SHA-256, reason and date are shown to anyone whose upload or download is refused.

            """;

    /**
     * One blocked file. Reason and date are null for hand-written lines that leave them out.
     * Serialized as-is into the upload response, so its components are public API.
     */
    public record BlockedEntry(String hash, String reason, LocalDateTime blockedAt) {

        private static final DateTimeFormatter DISPLAY_DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

        /** The details as one human-readable line, for messages and the admin console. */
        public String describe() {
            return "SHA-256: %s, blocked on: %s, reason: %s".formatted(
                    hash,
                    blockedAt != null ? DISPLAY_DATE.format(blockedAt) : "unknown",
                    reason != null ? reason : "not specified");
        }

        private String toFileLine() {
            return "%s | %s | %s".formatted(hash, reason, blockedAt);
        }
    }

    /**
     * A fresh digest per call. ThreadLocal caching used to live here, but with
     * spring.threads.virtual.enabled every request gets its own thread, so the cache
     * never hit — it only added a ThreadLocal map entry per request.
     */
    private static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    // Never mutated once published: readers get a consistent snapshot without locking, and
    // a reload swaps the reference, so there is no window where hashes appear unblocked.
    private volatile Map<String, BlockedEntry> entries = Map.of();
    private final ReentrantLock writeLock = new ReentrantLock();
    private Path blocklistPath;
    private WatchService watchService;
    private ExecutorService watchExecutor;
    private final AtomicBoolean running = new AtomicBoolean(true);

    @Value("${storage.upload-dir:./data/uploads}")
    private String uploadDir;

    @PostConstruct
    public void init() {
        // Blocklist file is in the data directory (parent of uploads)
        Path dataDir = Path.of(uploadDir).getParent();
        if (dataDir == null) {
            dataDir = Path.of("./data");
        }
        blocklistPath = dataDir.resolve(FILE_NAME);

        try {
            ensureFileExists();
            entries = readEntries();
        } catch (IOException e) {
            // Fail closed: running on with an empty list would let every blocked file through
            throw new IllegalStateException("Could not initialize the hash blocklist at " + blocklistPath, e);
        }

        startFileWatcher(dataDir);
        log.info("Hash blocklist service initialized with {} blocked hashes (auto-reload enabled)", entries.size());
    }

    /**
     * Start watching the blocklist file for changes.
     */
    private void startFileWatcher(Path directory) {
        try {
            // Ensure directory exists
            Files.createDirectories(directory);

            watchService = FileSystems.getDefault().newWatchService();
            directory.register(watchService, StandardWatchEventKinds.ENTRY_MODIFY, StandardWatchEventKinds.ENTRY_CREATE);

            watchExecutor = Executors.newThreadPerTaskExecutor(
                    Thread.ofVirtual().name("blocklist-watcher").factory());

            watchExecutor.submit(() -> {
                log.debug("Blocklist file watcher started for {}", directory);
                while (running.get()) {
                    try {
                        WatchKey key = watchService.take();
                        boolean shouldReload = false;
                        // Drain all events, only reload once even if multiple events occur
                        for (WatchEvent<?> event : key.pollEvents()) {
                            Path changed = (Path) event.context();
                            if (changed != null && changed.toString().equals(FILE_NAME)) {
                                shouldReload = true;
                            }
                        }
                        key.reset();
                        if (shouldReload) {
                            // Small delay to ensure file write is complete and consolidate rapid events
                            // LockSupport.parkNanos is virtual-thread-friendly (no monitor pinning)
                            LockSupport.parkNanos(200_000_000L); // 200ms
                            // Drain any additional events that came in during the delay
                            WatchKey additionalKey = watchService.poll();
                            while (additionalKey != null) {
                                additionalKey.pollEvents(); // Discard events
                                additionalKey.reset();
                                additionalKey = watchService.poll();
                            }
                            log.info("Blocklist file changed, reloading...");
                            reload();
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    } catch (ClosedWatchServiceException e) {
                        break;
                    } catch (Exception e) {
                        log.warn("Error in blocklist file watcher: {}", e.getMessage());
                    }
                }
                log.debug("Blocklist file watcher stopped");
            });

        } catch (IOException e) {
            log.warn("Could not start blocklist file watcher: {}", e.getMessage());
        }
    }

    @PreDestroy
    public void shutdown() {
        running.set(false);
        if (watchService != null) {
            try {
                watchService.close();
            } catch (IOException e) {
                log.debug("Error closing watch service: {}", e.getMessage());
            }
        }
        if (watchExecutor != null) {
            watchExecutor.shutdownNow();
        }
    }

    private void ensureFileExists() throws IOException {
        if (Files.exists(blocklistPath)) {
            return;
        }
        Files.createDirectories(blocklistPath.getParent());
        try {
            Files.writeString(blocklistPath, FILE_HEADER, StandardOpenOption.CREATE_NEW);
            log.info("Created blocklist file at {}", blocklistPath);
        } catch (FileAlreadyExistsException e) {
            log.debug("Blocklist file appeared while creating it, keeping the existing one");
        }
    }

    private Map<String, BlockedEntry> readEntries() throws IOException {
        // Decoded leniently on purpose. A strict reader throws on the first umlaut of a reason
        // saved as ANSI by a Windows editor, which would cost the entire list over one character.
        String content = new String(Files.readAllBytes(blocklistPath), StandardCharsets.UTF_8);
        if (content.startsWith("﻿")) {
            content = content.substring(1);
        }

        Map<String, BlockedEntry> loaded = new LinkedHashMap<>();
        List<String> lines = content.lines().toList();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (line.isEmpty() || line.charAt(0) == '#') {
                continue;
            }
            BlockedEntry entry = parseLine(line);
            if (entry == null) {
                // A typo here would otherwise look like a working block that never matches
                log.warn("Ignoring line {} of {}: it does not start with a SHA-256 hash", i + 1, blocklistPath);
                continue;
            }
            loaded.put(entry.hash(), entry);
        }
        return loaded;
    }

    /**
     * Parses {@code HASH | REASON | DATE}. Only the hash is required. Reason and date may
     * come in either order, since these lines are also written by hand.
     *
     * @return the entry, or null if the line does not start with a SHA-256 hash
     */
    private static BlockedEntry parseLine(String line) {
        String[] fields = line.split("\\|");
        String hash = fields[0].trim().toLowerCase(Locale.ROOT);
        if (!SHA256.matcher(hash).matches()) {
            return null;
        }

        LocalDateTime blockedAt = null;
        List<String> reason = new ArrayList<>();
        for (int i = 1; i < fields.length; i++) {
            String field = fields[i].trim();
            LocalDateTime date = blockedAt == null ? parseDate(field) : null;
            if (date != null) {
                blockedAt = date;
            } else if (!field.isEmpty()) {
                reason.add(field);
            }
        }
        return new BlockedEntry(hash, reason.isEmpty() ? null : String.join(" | ", reason), blockedAt);
    }

    private static LocalDateTime parseDate(String text) {
        try {
            return LocalDateTime.parse(text);
        } catch (DateTimeParseException notADateTime) {
            try {
                return LocalDate.parse(text).atStartOfDay();
            } catch (DateTimeParseException notADate) {
                return null;
            }
        }
    }

    /**
     * Look up the block for a file hash, if there is one.
     */
    public Optional<BlockedEntry> find(String hash) {
        if (hash == null || hash.isEmpty()) {
            return Optional.empty();
        }
        return Optional.ofNullable(entries.get(hash.toLowerCase(Locale.ROOT)));
    }

    /**
     * Add a hash to the blocklist. Written to disk first: an entry that only lived in memory
     * would vanish on the next reload or restart while the admin believes it is blocked.
     *
     * @return the entry now in force, which is the existing one if the hash was already blocked
     * @throws IllegalArgumentException if the hash is not SHA-256 or the reason is blank
     * @throws IOException if the file could not be written; the hash is then not blocked
     */
    public BlockedEntry addToBlocklist(String hash, String reason) throws IOException {
        String normalizedHash = hash == null ? "" : hash.trim().toLowerCase(Locale.ROOT);
        if (!SHA256.matcher(normalizedHash).matches()) {
            throw new IllegalArgumentException("Invalid SHA-256 hash. Must be 64 hex characters.");
        }
        // Line breaks and pipes would let a reason forge further entries or fields
        String cleanReason = reason == null ? "" : reason.replaceAll("\\p{Cntrl}", " ").replace('|', '/').trim();
        if (cleanReason.isEmpty()) {
            throw new IllegalArgumentException("A reason is required.");
        }

        writeLock.lock();
        try {
            BlockedEntry existing = entries.get(normalizedHash);
            if (existing != null) {
                return existing;
            }

            BlockedEntry entry = new BlockedEntry(
                    normalizedHash, cleanReason, LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS));
            ensureFileExists();
            Files.writeString(blocklistPath,
                    (endsWithLineBreak() ? "" : System.lineSeparator()) + entry.toFileLine() + System.lineSeparator(),
                    StandardOpenOption.APPEND);

            Map<String, BlockedEntry> updated = new LinkedHashMap<>(entries);
            updated.put(normalizedHash, entry);
            entries = updated;

            log.info("Added hash {} to blocklist (reason: {})", normalizedHash, cleanReason);
            return entry;
        } finally {
            writeLock.unlock();
        }
    }

    /** Hand-edited files often lack a final line break, and appending would fuse two entries. */
    private boolean endsWithLineBreak() throws IOException {
        byte[] content = Files.readAllBytes(blocklistPath);
        return content.length == 0 || content[content.length - 1] == '\n';
    }

    /**
     * Compute SHA-256 hash of a byte array.
     */
    public String computeHash(byte[] data) {
        return HEX.formatHex(newDigest().digest(data));
    }

    /**
     * Wraps a stream so its SHA-256 falls out as a side effect of reading it. Lets a
     * large upload be hashed and encrypted in a single pass instead of being buffered
     * in full just to hash it.
     */
    public DigestInputStream digestingStream(InputStream inputStream) {
        return new DigestInputStream(inputStream, newDigest());
    }

    /** Hash of everything read through a {@link #digestingStream} so far. */
    public String finishHash(DigestInputStream stream) {
        return HEX.formatHex(stream.getMessageDigest().digest());
    }

    /**
     * Get the number of blocked hashes.
     */
    public int getBlockedCount() {
        return entries.size();
    }

    /**
     * All blocked hashes with their date and reason, in file order.
     */
    public List<BlockedEntry> getEntries() {
        return List.copyOf(entries.values());
    }

    /**
     * Reload the blocklist from disk, recreating the file if it was removed. If the file
     * cannot be read, the entries already in memory stay in force.
     */
    public void reload() {
        writeLock.lock();
        try {
            ensureFileExists();
            entries = readEntries();
            log.info("Reloaded blocklist with {} hashes", entries.size());
        } catch (IOException e) {
            log.error("Failed to reload blocklist, keeping the {} hashes already loaded: {}",
                    entries.size(), e.getMessage());
        } finally {
            writeLock.unlock();
        }
    }
}
