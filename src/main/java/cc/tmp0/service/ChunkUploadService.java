package cc.tmp0.service;

import cc.tmp0.config.StorageConfig;
import cc.tmp0.security.FileValidationService;
import cc.tmp0.security.RateLimiterService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import jakarta.annotation.PostConstruct;
import java.io.*;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.time.Instant;

@Service
@RequiredArgsConstructor
@Slf4j
public class ChunkUploadService {

    private final StorageConfig storageConfig;
    private final FileStorageService fileStorageService;
    private final RateLimiterService rateLimiterService;

    private Path chunksPath;

    // Track upload sessions: uploadId -> UploadSession
    private final Map<String, UploadSession> uploadSessions = new ConcurrentHashMap<>();

    // Track sessions per IP to prevent DoS (lock-free with AtomicInteger)
    private final ConcurrentHashMap<String, AtomicInteger> sessionsPerIp = new ConcurrentHashMap<>();

    /**
     * Bytes announced by uploads that are still on their way: sessions in progress and
     * completed ones that are being stored. The storage quota only counts what is in the
     * database, so without this any number of sessions could each be admitted against the
     * same free space and fill the disk together before a single one was finished.
     */
    private final AtomicLong reservedBytes = new AtomicLong();

    /** Directories of uploads that are being stored right now; the sweep must leave them alone. */
    private final Set<String> completing = ConcurrentHashMap.newKeySet();

    // Max concurrent sessions per IP
    private static final int MAX_SESSIONS_PER_IP = 3;

    /** One answer for "no such upload" and "not yours", so that the difference tells nobody anything. */
    private static final String SESSION_NOT_FOUND = "Upload session not found";

    // All three come from storage.chunked.* — hardcoding them here is what made
    // /api/v2/config advertise parameters the service then rejected, and what capped
    // chunked uploads far below the advertised max file size.
    private int chunkSize;
    private int apiChunkSize;
    private int maxChunks;
    private long sessionTimeoutMs;

    @PostConstruct
    public void init() {
        StorageConfig.Chunked cfg = storageConfig.getChunked();
        this.chunkSize = (int) Math.min(cfg.getChunkSizeBytes(), Integer.MAX_VALUE);
        this.apiChunkSize = (int) Math.min(cfg.getApiChunkSizeBytes(), Integer.MAX_VALUE);
        this.maxChunks = cfg.getMaxChunks();
        this.sessionTimeoutMs = cfg.getSessionTimeoutMinutes() * 60_000L;

        long capacity = (long) chunkSize * maxChunks;
        if (capacity < storageConfig.getMaxFileSizeBytes()) {
            log.warn("Chunked upload capacity ({} bytes) is below the max file size ({} bytes) — "
                            + "uploads above the capacity will be rejected as 'too many chunks'",
                    capacity, storageConfig.getMaxFileSizeBytes());
        }

        chunksPath = Path.of(storageConfig.getChunksDir()).toAbsolutePath().normalize();
        try {
            Files.createDirectories(chunksPath);
            log.info("Chunks directory created at: {} (chunkSize={} MB, maxChunks={})",
                    chunksPath, chunkSize / (1024 * 1024), maxChunks);
        } catch (IOException e) {
            throw new RuntimeException("Could not create chunks directory", e);
        }
    }

    /** Chunk size clients must use — served by /api/upload/init and /api/v2/config */
    public int getChunkSize() {
        return chunkSize;
    }

    /** Chunk size of the public API, and the largest file it takes in one request */
    public int getApiChunkSize() {
        return apiChunkSize;
    }

    /** Maximum number of chunks per upload */
    public int getMaxChunks() {
        return maxChunks;
    }

    /**
     * A refusal the client can do something about. Its message is written for the client and
     * goes out as it is; anything else that goes wrong in here is answered in general terms.
     * Whoever writes a client of their own has only these messages to go by: an upload that
     * is refused for a chunk one byte short used to be told "Failed to upload chunk", and one
     * that met a full disk "Failed to initialize upload".
     */
    public static final class UploadRefusedException extends RuntimeException {
        private final boolean tooManyAtOnce;

        UploadRefusedException(String message) {
            this(message, false);
        }

        UploadRefusedException(String message, boolean tooManyAtOnce) {
            super(message);
            this.tooManyAtOnce = tooManyAtOnce;
        }

        /** true when the request itself is fine and this client only has too much going on right now */
        public boolean tooManyAtOnce() {
            return tooManyAtOnce;
        }
    }

    /**
     * Initialize a new chunked upload session for the web page, in chunks of {@link #getChunkSize()}.
     *
     * @throws UploadRefusedException if the upload cannot be accepted as announced
     */
    public String initUpload(String fileName, long totalSize, int totalChunks, String clientIp) {
        return initUpload(fileName, totalSize, totalChunks, chunkSize, clientIp);
    }

    /**
     * Starts an upload through the public API, in chunks of {@link #getApiChunkSize()}. The
     * client does not announce the number of chunks; it follows from the size.
     *
     * @return the upload id
     * @throws UploadRefusedException if the upload cannot be accepted
     */
    public String initApiUpload(String fileName, long totalSize, String clientIp) {
        long chunks = totalSize <= 0 ? 0 : (totalSize + apiChunkSize - 1) / apiChunkSize;
        return initUpload(fileName, totalSize, (int) Math.min(chunks, Integer.MAX_VALUE), apiChunkSize, clientIp);
    }

    private String initUpload(String fileName, long totalSize, int totalChunks, int chunkSize, String clientIp) {
        // Defense-in-depth: Validate totalSize
        if (totalSize <= 0) {
            throw new UploadRefusedException("Invalid file size: must be positive");
        }
        if (totalSize > storageConfig.getMaxFileSizeBytes()) {
            throw new UploadRefusedException("File exceeds maximum size of " + storageConfig.getMaxFileSizeHuman());
        }
        if (fileName == null || fileName.isBlank() || fileName.length() > 1024) {
            throw new UploadRefusedException("Invalid file name");
        }
        // Storing the file checks the name again and would refuse it then, after the last chunk
        String nameProblem = FileValidationService.problemWithName(fileName);
        if (nameProblem != null) {
            throw new UploadRefusedException(nameProblem);
        }

        // Validate totalChunks to prevent integer overflow DoS
        if (totalChunks <= 0) {
            throw new UploadRefusedException("Invalid chunk count: must be positive");
        }
        if (totalChunks > maxChunks) {
            throw new UploadRefusedException("Too many chunks: maximum is " + maxChunks);
        }

        // The number of chunks follows from the size: every chunk is full except the last.
        // That is what makes each chunk's size checkable when it arrives, see uploadChunk.
        long expectedChunks = (totalSize + chunkSize - 1) / chunkSize; // Ceiling division
        if (expectedChunks != totalChunks) {
            throw new UploadRefusedException("totalChunks does not match totalSize: a chunk has " + chunkSize
                    + " bytes and the last one what is left, which makes " + expectedChunks + " for this file");
        }

        // SEC-3: Check storage quota before accepting chunked upload, counting what other
        // unfinished uploads have already been promised. Everything after the reservation
        // sits in the try: the lookup below is a database query, and when it failed the
        // reservation used to stay for good, one refused upload nearer to "storage full".
        long reservedWithThis = reservedBytes.addAndGet(totalSize);
        boolean admitted = false;
        String ipHash = hashIp(clientIp);
        try {
            if (fileStorageService.getStorageUsed() + reservedWithThis > storageConfig.getMaxTotalStorageBytes()) {
                throw new UploadRefusedException("Storage limit reached. Please try again later.");
            }

            String uploadId = UUID.randomUUID().toString().replace("-", "").substring(0, 16);

            if (!tryAcquireSession(ipHash)) {
                throw new UploadRefusedException(
                        "Too many active upload sessions. Please wait for current uploads to complete.", true);
            }

            Path uploadDir = safeResolve(uploadId);
            try {
                Files.createDirectories(uploadDir);
            } catch (IOException e) {
                // Rollback session counter on failure
                releaseSession(ipHash);
                throw new RuntimeException("Could not create upload directory", e);
            }

            // Store hashed IP in session for zero-knowledge session validation
            UploadSession session = new UploadSession(
                    uploadId,
                    fileName,
                    totalSize,
                    totalChunks,
                    chunkSize,
                    uploadDir,
                    Instant.now(),
                    ipHash
            );

            uploadSessions.put(uploadId, session);
            admitted = true;
            // Zero-knowledge: Minimal logging
            log.debug("Chunked upload initialized");

            return uploadId;
        } finally {
            if (!admitted) {
                reservedBytes.addAndGet(-totalSize);
            }
        }
    }

    /**
     * The session, if there is one and this client started it. Everything a client can do to
     * a session goes through here: the id is a secret between the server and the uploader's
     * browser, but it should not be the only thing that stands between a stranger and
     * someone else's half-finished upload.
     */
    private UploadSession sessionOf(String uploadId, String clientIp) {
        UploadSession session = uploadSessions.get(uploadId);
        if (session == null) {
            return null;
        }
        // Zero-knowledge: Compare hashed IPs, no raw IP addresses stored
        String clientIpHash = hashIp(clientIp);
        if (session.clientIpHash != null && !"unknown".equals(session.clientIpHash)
                && !session.clientIpHash.equals(clientIpHash)) {
            return null;
        }
        return session;
    }

    /**
     * Upload a chunk
     *
     * @return false if the chunk could not be written
     * @throws UploadRefusedException if there is no such session for this client, or the chunk
     *                                is not the one its position calls for
     */
    public boolean uploadChunk(String uploadId, int chunkIndex, MultipartFile chunk, String clientIp) {
        UploadSession session = sessionOf(uploadId, clientIp);
        if (session == null) {
            // The same answer whether the id is unknown or someone else's, to prevent enumeration
            throw new UploadRefusedException(SESSION_NOT_FOUND);
        }

        // Validate chunk index (Defense-in-depth)
        if (chunkIndex < 0 || chunkIndex >= session.totalChunks) {
            throw new UploadRefusedException("Invalid chunk index: this upload has chunks 0 to "
                    + (session.totalChunks - 1));
        }

        // Every chunk has exactly the size its position gives it: full, or the remainder for
        // the last. A size that was merely capped let a file arrive as "one byte, then the
        // rest", and whatever looked at the beginning of the upload (is this an executable?)
        // saw one byte.
        long expectedSize = chunkIndex < session.totalChunks - 1
                ? session.chunkSize
                : session.totalSize - (long) session.chunkSize * (session.totalChunks - 1);
        if (chunk.getSize() != expectedSize) {
            log.warn("Chunk of the wrong size rejected: {} bytes (expected: {})", chunk.getSize(), expectedSize);
            throw new UploadRefusedException("Chunk has the wrong size: chunk " + chunkIndex + " of this upload has "
                    + expectedSize + " bytes, not " + chunk.getSize());
        }

        session.lastActivity = Instant.now();

        try {
            // Written under another name and moved into place: a chunk that is sent twice at
            // the same moment (a retry racing the original) ends up as one of the two, whole,
            // instead of both writing into the same file.
            Path chunkFile = session.uploadDir.resolve("chunk_" + chunkIndex);
            Path incoming = Files.createTempFile(session.uploadDir, "incoming_" + chunkIndex + "_", ".part");
            try {
                chunk.transferTo(incoming);
                // Not once the upload is being stored: a chunk that came in late used to
                // replace the one that had just been checked, or was being read
                synchronized (session) {
                    if (session.sealed) {
                        throw new UploadRefusedException(SESSION_NOT_FOUND);
                    }
                    moveIntoPlace(incoming, chunkFile);
                }
            } finally {
                Files.deleteIfExists(incoming);
            }
            session.uploadedChunks.add(chunkIndex);

            log.debug("Chunk {} uploaded for session {}", chunkIndex, uploadId);
            return true;
        } catch (IOException e) {
            log.error("Failed to upload chunk {} for session {}", chunkIndex, uploadId, e);
            return false;
        }
    }

    private static void moveIntoPlace(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Get upload progress
     *
     * @return null if there is no such session or it belongs to another client
     */
    public UploadProgress getProgress(String uploadId, String clientIp) {
        UploadSession session = sessionOf(uploadId, clientIp);
        if (session == null) {
            return null;
        }

        int uploadedCount = session.uploadedChunks.size();
        return new UploadProgress(
                uploadId,
                session.fileName,
                session.totalSize,
                session.totalChunks,
                uploadedCount,
                (double) uploadedCount / session.totalChunks * 100
        );
    }

    /**
     * A finished chunked upload, ready to be stored. The chunks stay where they were
     * uploaded and are read one after the other; they used to be copied into one merged file
     * first, a second full write of up to 2 GB that the client waited for and that the
     * storage step then read once more.
     *
     * <p>Closing it removes the chunks and gives the reserved space back.
     */
    public final class CompletedUpload implements AutoCloseable {
        private final UploadSession session;
        private final List<Path> chunks;
        private final long size;
        private final AtomicBoolean closed = new AtomicBoolean();

        private CompletedUpload(UploadSession session, List<Path> chunks, long size) {
            this.session = session;
            this.chunks = chunks;
            this.size = size;
        }

        public String fileName() {
            return session.fileName;
        }

        public long size() {
            return size;
        }

        /** The upload as one file under its original name. Can be read any number of times until closed. */
        public MultipartFile asMultipartFile(String contentType) {
            return new ChunkedMultipartFile(chunks, size, session.fileName, contentType);
        }

        @Override
        public void close() {
            if (closed.compareAndSet(false, true)) {
                deleteDirectory(session.uploadDir);
                completing.remove(session.uploadId);
                reservedBytes.addAndGet(-session.totalSize);
            }
        }
    }

    /**
     * Claims a session whose chunks are all there. Of several requests for the same upload
     * only one gets it; the others are told there is no such session, where they used to
     * merge and store the same upload a second time.
     *
     * @throws UploadRefusedException if there is no such session for this client or chunks
     *                                are missing
     * @throws RuntimeException       if the chunks on disk do not add up to the announced size
     */
    public CompletedUpload completeUpload(String uploadId, String clientIp) throws IOException {
        UploadSession session = sessionOf(uploadId, clientIp);
        if (session == null) {
            throw new UploadRefusedException(SESSION_NOT_FOUND);
        }

        // Verify all chunks uploaded
        if (session.uploadedChunks.size() != session.totalChunks) {
            throw new UploadRefusedException("Not all chunks uploaded: " +
                    session.uploadedChunks.size() + "/" + session.totalChunks);
        }

        // From here on the session is this caller's alone. Leaving the session map and
        // entering the "being stored" set is one step, so the sweep never sees the
        // directory as belonging to nobody.
        boolean[] claimed = {false};
        uploadSessions.computeIfPresent(uploadId, (id, current) -> {
            if (current != session) {
                return current;
            }
            completing.add(id);
            claimed[0] = true;
            return null;
        });
        if (!claimed[0]) {
            throw new UploadRefusedException(SESSION_NOT_FOUND);
        }
        // No chunk is put in place from here on; one that is being moved right now finishes first
        synchronized (session) {
            session.sealed = true;
        }
        releaseSession(session.clientIpHash);

        CompletedUpload completed = null;
        try {
            List<Path> chunks = new ArrayList<>(session.totalChunks);
            long size = 0;
            for (int i = 0; i < session.totalChunks; i++) {
                Path chunkFile = session.uploadDir.resolve("chunk_" + i);
                size += Files.size(chunkFile); // throws if a chunk went missing
                chunks.add(chunkFile);
            }
            if (size != session.totalSize) {
                throw new RuntimeException("Uploaded size does not match the announced size");
            }

            // Zero-knowledge: Minimal logging
            log.debug("Chunked upload completed");
            completed = new CompletedUpload(session, Collections.unmodifiableList(chunks), size);
            return completed;
        } finally {
            if (completed == null) {
                deleteDirectory(session.uploadDir);
                completing.remove(uploadId);
                reservedBytes.addAndGet(-session.totalSize);
            }
        }
    }

    /**
     * Cancel and cleanup an upload session
     *
     * @return false if there is no such session for this client
     */
    public boolean cancelUpload(String uploadId, String clientIp) {
        if (sessionOf(uploadId, clientIp) == null) {
            return false;
        }
        cleanupSession(uploadId);
        return true;
    }

    /**
     * Atomic check-and-increment of the per-IP session counter. Uses compute() rather
     * than computeIfAbsent()+incrementAndGet() so a rejected request never leaves a
     * zero-valued entry behind — that leak grew the map by one entry per blocked IP.
     *
     * @return true if a session slot was claimed
     */
    private boolean tryAcquireSession(String ipHash) {
        boolean[] admitted = {false};
        sessionsPerIp.compute(ipHash, (key, existing) -> {
            if (existing == null) {
                admitted[0] = true;
                return new AtomicInteger(1);
            }
            if (existing.get() < MAX_SESSIONS_PER_IP) {
                existing.incrementAndGet();
                admitted[0] = true;
            }
            return existing;
        });
        return admitted[0];
    }

    /** Releases a session slot, dropping the map entry when the last one goes. */
    private void releaseSession(String ipHash) {
        if (ipHash != null) {
            sessionsPerIp.computeIfPresent(ipHash, (key, counter) -> counter.decrementAndGet() <= 0 ? null : counter);
        }
    }

    private void cleanupSession(String uploadId) {
        UploadSession session = uploadSessions.remove(uploadId);
        if (session != null) {
            // Zero-knowledge: Uses hashed IP for counter tracking
            releaseSession(session.clientIpHash);
            reservedBytes.addAndGet(-session.totalSize);
            deleteDirectory(session.uploadDir);
        }
    }

    private void deleteDirectory(Path directory) {
        if (!Files.exists(directory)) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
            for (Path path : stream) {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException e) {
                    log.warn("Failed to delete: {}", path);
                }
            }
        } catch (IOException e) {
            log.warn("Failed to list session directory: {}", directory);
        }
        try {
            Files.deleteIfExists(directory);
        } catch (IOException e) {
            log.warn("Failed to delete session directory: {}", directory);
        }
    }

    /**
     * Cleanup stale sessions on the configured interval. Also removes what a request that
     * died half-way left behind and nothing else deletes: chunk directories whose session
     * is gone.
     */
    @Scheduled(fixedRateString = "#{${storage.chunked.cleanup-interval-minutes:15} * 60000}")
    public void cleanupExpiredSessions() {
        Instant cutoff = Instant.now().minusMillis(sessionTimeoutMs);

        // Collected first: cleanupSession removes entries from the map being iterated
        List<String> expired = new ArrayList<>();
        uploadSessions.forEach((uploadId, session) -> {
            if (session.lastActivity.isBefore(cutoff)) {
                expired.add(uploadId);
            }
        });
        expired.forEach(this::cleanupSession);

        sweepLeftovers(cutoff);
    }

    /**
     * A chunk directory is normally deleted when its upload is stored or cancelled. If
     * that request died in between, it would sit in the chunks directory forever; this
     * catches those.
     */
    private void sweepLeftovers(Instant cutoff) {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(chunksPath)) {
            for (Path entry : stream) {
                String name = entry.getFileName().toString();
                try {
                    if (!Files.getLastModifiedTime(entry).toInstant().isBefore(cutoff)) {
                        continue;
                    }
                    if (Files.isDirectory(entry)) {
                        if (!uploadSessions.containsKey(name) && !completing.contains(name)) {
                            deleteDirectory(entry);
                            log.debug("Removed abandoned chunk directory");
                        }
                    }
                } catch (IOException e) {
                    log.warn("Failed to inspect leftover in chunks directory: {}", e.getMessage());
                }
            }
        } catch (IOException e) {
            log.warn("Failed to sweep chunks directory: {}", e.getMessage());
        }
    }

    // Inner classes
    private static class UploadSession {
        final String uploadId;
        final String fileName;
        final long totalSize;
        final int totalChunks;
        final int chunkSize;
        final Path uploadDir;
        final String clientIpHash; // Zero-knowledge: Store only hashed IP
        final Set<Integer> uploadedChunks = ConcurrentHashMap.newKeySet();
        volatile Instant lastActivity; // volatile: written by request threads, read by cleanup scheduler
        /** Set once the upload is being stored; guarded by the session's own monitor. */
        boolean sealed;

        UploadSession(String uploadId, String fileName, long totalSize, int totalChunks, int chunkSize,
                      Path uploadDir, Instant lastActivity, String clientIpHash) {
            this.uploadId = uploadId;
            this.fileName = fileName;
            this.totalSize = totalSize;
            this.totalChunks = totalChunks;
            this.chunkSize = chunkSize;
            this.uploadDir = uploadDir;
            this.lastActivity = lastActivity;
            this.clientIpHash = clientIpHash;
        }
    }

    public record UploadProgress(
            String uploadId,
            String fileName,
            long totalSize,
            int totalChunks,
            int uploadedChunks,
            double percentComplete
    ) {}

    /** Several chunk files presented as the one file they are the pieces of. */
    private record ChunkedMultipartFile(List<Path> chunks, long size, String originalFilename, String contentType)
            implements MultipartFile {

        @Override
        public String getName() {
            return "file";
        }

        @Override
        public String getOriginalFilename() {
            return originalFilename;
        }

        @Override
        public String getContentType() {
            return contentType;
        }

        @Override
        public boolean isEmpty() {
            return size == 0;
        }

        @Override
        public long getSize() {
            return size;
        }

        @Override
        public byte[] getBytes() throws IOException {
            try (InputStream in = getInputStream()) {
                return in.readAllBytes();
            }
        }

        /** The chunks in order, each opened only when the one before it has been read. */
        @Override
        public InputStream getInputStream() {
            Iterator<Path> remaining = chunks.iterator();
            return new SequenceInputStream(new Enumeration<>() {
                @Override
                public boolean hasMoreElements() {
                    return remaining.hasNext();
                }

                @Override
                public InputStream nextElement() {
                    try {
                        return Files.newInputStream(remaining.next());
                    } catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                }
            });
        }

        @Override
        public void transferTo(File dest) throws IOException {
            try (InputStream in = getInputStream()) {
                Files.copy(in, dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }

    /**
     * Defense-in-depth: Validates that a resolved path stays within the chunks directory.
     * Prevents path traversal attacks even if uploadId somehow gets manipulated.
     */
    private Path safeResolve(String identifier) {
        Path resolved = chunksPath.resolve(identifier).normalize();
        if (!resolved.startsWith(chunksPath)) {
            log.error("Path traversal attempt detected! Identifier: {}", identifier);
            throw new SecurityException("Invalid path");
        }
        return resolved;
    }

    /**
     * Delegates IP hashing to the centralized RateLimiterService which uses
     * HMAC-SHA256 with a configurable secret — stronger than the previous
     * SHA-256 with hardcoded salt, and consistent across all services.
     */
    private String hashIp(String ip) {
        if (ip == null || "unknown".equals(ip)) {
            return "unknown";
        }
        return rateLimiterService.hashIp(ip);
    }
}
