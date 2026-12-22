package cc.tmp0.service;

import cc.tmp0.entity.TransparencyLogEntry;
import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.TransparencyLogRepository;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.HexFormat;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.data.domain.PageRequest;

/**
 * Transparency Log Service - Certificate Transparency style logging
 *
 * Features:
 * - Append-only log with cryptographic integrity
 * - Merkle tree for efficient proof of inclusion
 * - HMAC-SHA256 signatures for authenticity
 * - Public verifiable hashes (no private data)
 *
 * Similar to Certificate Transparency (RFC 6962):
 * - Signed Tree Head (STH)
 * - Merkle Audit Proofs
 * - Consistency Proofs
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class TransparencyLogService {

    private final TransparencyLogRepository logRepository;
    private final ObjectMapper objectMapper;
    private final PlatformTransactionManager transactionManager;

    /**
     * The per-operation counts are one grouped scan of the whole log, and the route that shows
     * them is public. Half a minute of staleness is invisible on that page; a scan per request
     * of a table that only grows is not.
     */
    private final Cache<String, Map<String, Long>> statisticsCache = Caffeine.newBuilder()
            .maximumSize(1)
            .expireAfterWrite(java.time.Duration.ofSeconds(30))
            .build();

    @Value("${app.transparency.signing-key:}")
    private String configuredSigningKey;

    private byte[] signingKey;

    private static final String PROTOCOL_VERSION = "1.0";
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat HEX = HexFormat.of();

    /** previousHash of the very first entry in a chain */
    private static final String GENESIS_HASH = "0".repeat(64);

    /**
     * The log is a Merkle Mountain Range: a list of completed perfect subtrees, largest
     * first. Appending a leaf carries like a binary counter, so both the new root and
     * the new entry's inclusion proof come out in O(log n) with O(log n) memory.
     *
     * The previous implementation kept every entry hash in a list and recomputed the
     * whole tree on every append — 2n SHA-256 operations and two n-sized array copies
     * per upload, download and delete, all while holding the lock.
     */
    private record Subtree(String hash, long leaves) {}

    private final Deque<Subtree> subtrees = new ArrayDeque<>();
    private long treeSize;
    private String lastEntryHash = GENESIS_HASH;
    private volatile String cachedMerkleRoot;

    /**
     * ReentrantLock, not synchronized: on Java 21 a synchronized block pins the carrier
     * thread across blocking calls, and the repository save inside this lock is exactly
     * such a call. The save has to stay inside — releasing the lock first would let a
     * failed insert leave a hash in the chain that no row backs, permanently breaking
     * verification for every entry after it.
     */
    private final ReentrantLock logLock = new ReentrantLock();

    @PostConstruct
    public void init() {
        boolean ephemeralKey = configuredSigningKey == null || configuredSigningKey.isEmpty();

        if (!ephemeralKey) {
            signingKey = Base64.getDecoder().decode(configuredSigningKey);
        } else {
            signingKey = new byte[32];
            new SecureRandom().nextBytes(signingKey);
        }

        if (ephemeralKey) {
            // Entries signed with a previous run's random key can never verify again, and
            // the files they describe were already wiped by StartupCleanupService. Keeping
            // them would make /transparency/verify report "Signature verification failed"
            // for everything predating this boot. Configure app.transparency.signing-key
            // to keep the log across restarts.
            long discarded = logRepository.count();
            if (discarded > 0) {
                logRepository.deleteAllInBatch();
            }
            log.info("Transparency log using ephemeral signing key — discarded {} unverifiable entries", discarded);
        }

        // Rebuild the Merkle state. This is the one unavoidable O(n) pass; it only touches the
        // hash column, and reads it through a cursor so the heap holds one batch at a time.
        // (@Transactional would be ignored here: @PostConstruct runs before the proxy exists.)
        TransactionTemplate readOnly = new TransactionTemplate(transactionManager);
        readOnly.setReadOnly(true);
        readOnly.executeWithoutResult(tx -> {
            try (Stream<String> hashes = logRepository.streamAllEntryHashesOrderById()) {
                hashes.forEach(hash -> {
                    appendToTree(hash);
                    lastEntryHash = hash;
                });
            }
        });
        cachedMerkleRoot = computeRoot();
        log.info("Merkle tree initialized with {} entries", treeSize);
    }

    /**
     * Log a file upload operation
     */
    public TransparencyLogEntry logUpload(UploadedFile file, String contentHash) {
        return createLogEntry(file.getFileId(), "UPLOAD", contentHash, file.getFileSize(), file.isClientEncrypted());
    }

    /**
     * Log a file download operation
     */
    public TransparencyLogEntry logDownload(String fileId, String contentHash, Long fileSize, boolean clientEncrypted) {
        return createLogEntry(fileId, "DOWNLOAD", contentHash, fileSize, clientEncrypted);
    }

    /**
     * Log a file deletion operation
     */
    public TransparencyLogEntry logDeletion(String fileId, String contentHash, Long fileSize) {
        return createLogEntry(fileId, "DELETE", contentHash, fileSize, false);
    }

    /**
     * Appends one entry. The row is written and committed in a transaction of its own while
     * the lock is held, and only then does the chain move on.
     *
     * <p>Both halves matter. Joining the caller's transaction meant the row became durable
     * some time after the lock was released: another entry could chain onto it and commit
     * first, and if the caller then rolled back, that entry pointed at a predecessor that
     * never existed. It also meant a failure in here marked the caller's transaction
     * rollback-only, so a logging problem failed the upload it was only meant to record.
     */
    private TransparencyLogEntry createLogEntry(String fileId, String operationType, String contentHash,
                                                Long fileSize, boolean clientEncrypted) {
        String logId = UUID.randomUUID().toString();
        long timestamp = Instant.now().toEpochMilli();
        String metadataHash = computeMetadataHash(fileId, operationType, timestamp, fileSize, clientEncrypted);

        TransactionTemplate ownTransaction = new TransactionTemplate(transactionManager);
        ownTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

        logLock.lock();
        // The tree as it is now, to put back if the row cannot be written: a leaf without a
        // row would give every later entry a root that a restart cannot reproduce
        List<Subtree> treeBefore = new ArrayList<>(subtrees);
        long sizeBefore = treeSize;
        try {
            String previousHash = lastEntryHash;
            String entryHash = computeEntryHash(logId, timestamp, contentHash, metadataHash, previousHash);

            List<String> proof = appendToTree(entryHash);
            String merkleRoot = computeRoot();

            String inclusionProofJson;
            try {
                inclusionProofJson = objectMapper.writeValueAsString(proof);
            } catch (JacksonException e) {
                log.error("Failed to serialize inclusion proof", e);
                inclusionProofJson = null;
            }

            TransparencyLogEntry entry = TransparencyLogEntry.builder()
                    .logId(logId)
                    .fileId(fileId)
                    .operationType(operationType)
                    .timestamp(timestamp)
                    .contentHash(contentHash)
                    .metadataHash(metadataHash)
                    .merkleRoot(merkleRoot)
                    .previousHash(previousHash)
                    .entryHash(entryHash)
                    .signature(signEntry(entryHash))
                    .clientEncrypted(clientEncrypted)
                    .fileSize(fileSize)
                    .treeSize(treeSize)
                    .protocolVersion(PROTOCOL_VERSION)
                    .inclusionProof(inclusionProofJson)
                    .build();

            TransparencyLogEntry toSave = entry;
            entry = ownTransaction.execute(tx -> logRepository.save(toSave));

            // Only advance the chain once the row is committed
            lastEntryHash = entryHash;
            cachedMerkleRoot = merkleRoot;

            log.debug("Transparency log entry created: {} for file {}", logId, fileId);
            return entry;
        } catch (RuntimeException e) {
            subtrees.clear();
            subtrees.addAll(treeBefore);
            treeSize = sizeBefore;
            throw e;
        } finally {
            logLock.unlock();
        }
    }

    /**
     * Appends a leaf to the mountain range, carrying equal-sized subtrees together.
     *
     * @return the inclusion proof for the appended leaf: first the siblings merged on the
     *         way up, then the remaining subtree roots from nearest to farthest left
     */
    private List<String> appendToTree(String leafHash) {
        List<String> proof = new ArrayList<>(8);
        Subtree carry = new Subtree(leafHash, 1);

        while (!subtrees.isEmpty() && subtrees.peekLast().leaves() == carry.leaves()) {
            Subtree left = subtrees.removeLast();
            proof.add(left.hash());
            carry = new Subtree(sha256Pair(left.hash(), carry.hash()), left.leaves() * 2);
        }
        subtrees.addLast(carry);
        treeSize++;

        Iterator<Subtree> it = subtrees.descendingIterator();
        it.next(); // skip the subtree just pushed — it contains the leaf itself
        while (it.hasNext()) {
            proof.add(it.next().hash());
        }
        return proof;
    }

    /** Folds the subtree roots right-to-left into the current Merkle root. */
    private String computeRoot() {
        if (subtrees.isEmpty()) {
            return sha256("");
        }
        Iterator<Subtree> it = subtrees.descendingIterator();
        String acc = it.next().hash();
        while (it.hasNext()) {
            acc = sha256Pair(it.next().hash(), acc);
        }
        return acc;
    }

    /**
     * Get all log entries for a file
     */
    @Transactional(readOnly = true)
    public List<TransparencyLogEntry> getEntriesForFile(String fileId) {
        return logRepository.findByFileIdOrderByTimestampAsc(fileId);
    }

    /** The most recent entry of a file, if it has any. */
    @Transactional(readOnly = true)
    public Optional<TransparencyLogEntry> getLatestEntryForFile(String fileId) {
        return logRepository.findFirstByFileIdOrderByTimestampDesc(fileId);
    }

    @Transactional(readOnly = true)
    public long countEntriesForFile(String fileId) {
        return logRepository.countByFileId(fileId);
    }

    /**
     * Verify a log entry's integrity
     */
    @Transactional(readOnly = true)
    public VerificationResult verifyEntry(String logId) {
        Optional<TransparencyLogEntry> optEntry = logRepository.findByLogId(logId);

        if (optEntry.isEmpty()) {
            return new VerificationResult(false, "Entry not found", null);
        }

        TransparencyLogEntry entry = optEntry.get();

        // Verify entry hash
        String expectedHash = computeEntryHash(
                entry.getLogId(),
                entry.getTimestamp(),
                entry.getContentHash(),
                entry.getMetadataHash(),
                entry.getPreviousHash()
        );

        if (!expectedHash.equals(entry.getEntryHash())) {
            return new VerificationResult(false, "Entry hash mismatch - data may have been tampered", entry);
        }

        // Verify signature
        String expectedSignature = signEntry(entry.getEntryHash());
        if (!expectedSignature.equals(entry.getSignature())) {
            return new VerificationResult(false, "Signature verification failed", entry);
        }

        // Verify chain integrity. The predecessor is found by hash, never by id-1: ids
        // come from a sequence and can have gaps, so an id-based lookup silently skipped
        // the check on gaps and reported false breakage when inserts interleaved.
        String previousHash = entry.getPreviousHash();
        if (previousHash != null && !GENESIS_HASH.equals(previousHash)
                && !logRepository.existsByEntryHash(previousHash)) {
            return new VerificationResult(false, "Chain integrity broken - predecessor not found", entry);
        }

        return new VerificationResult(true, "Entry verified successfully", entry);
    }

    /**
     * Verify a file's transparency log
     */
    public VerificationResult verifyFile(String fileId) {
        Optional<TransparencyLogEntry> optEntry = logRepository.findFirstByFileIdOrderByTimestampDesc(fileId);

        if (optEntry.isEmpty()) {
            return new VerificationResult(false, "No transparency log entry found for file", null);
        }

        return verifyEntry(optEntry.get().getLogId());
    }

    /**
     * Get signed tree head (current state)
     */
    public SignedTreeHead getSignedTreeHead() {
        long size;
        String merkleRoot;
        logLock.lock();
        try {
            size = treeSize;
            merkleRoot = cachedMerkleRoot;
        } finally {
            logLock.unlock();
        }
        if (merkleRoot == null) {
            merkleRoot = sha256("");
        }
        long timestamp = Instant.now().toEpochMilli();
        String signature = signEntry(merkleRoot + ":" + timestamp + ":" + size);

        return new SignedTreeHead(size, timestamp, merkleRoot, signature);
    }

    /**
     * Get recent public log entries (hashes only - no private data)
     */
    @Transactional(readOnly = true)
    public List<PublicLogEntry> getPublicLog(int limit) {
        // Use DB-level LIMIT instead of fetching 100 rows and truncating in Java
        return logRepository.findByOrderByTimestampDesc(PageRequest.of(0, limit)).stream()
                .map(e -> new PublicLogEntry(
                        e.getLogId(),
                        e.getOperationType(),
                        e.getTimestamp(),
                        e.getContentHash(),
                        e.getMerkleRoot(),
                        Boolean.TRUE.equals(e.getClientEncrypted()),
                        e.getFileSize() != null ? e.getFileSize() : 0L
                ))
                .toList();
    }

    /**
     * Get operation statistics
     */
    @Transactional(readOnly = true)
    public Map<String, Long> getStatistics() {
        return statisticsCache.get("operations", key -> {
            Map<String, Long> stats = new HashMap<>();
            logRepository.getOperationStatistics().forEach(row -> {
                // Hibernate 7 may wrap multi-select rows in a nested Object[]
                Object[] data = (row.length > 0 && row[0] instanceof Object[]) ? (Object[]) row[0] : row;
                stats.put((String) data[0], ((Number) data[1]).longValue());
            });
            return Map.copyOf(stats);
        });
    }

    // Helper methods

    private String computeMetadataHash(String fileId, String operation, long timestamp, Long fileSize, boolean clientEncrypted) {
        long size = fileSize != null ? fileSize : 0L;
        // Concatenation is ~5x faster than String.format on hot paths
        String data = fileId + ":" + operation + ":" + timestamp + ":" + size + ":" + clientEncrypted;
        return sha256(data);
    }

    private String computeEntryHash(String logId, long timestamp, String contentHash, String metadataHash, String previousHash) {
        String data = logId + ":" + timestamp + ":" + contentHash + ":" + metadataHash + ":" + previousHash;
        return sha256(data);
    }

    /**
     * Fresh Mac/MessageDigest instances per call. These used to be ThreadLocals, which
     * cache nothing when every request runs on its own virtual thread — they only added
     * a map entry per request and kept the objects alive until the thread died.
     */
    private String signEntry(String data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(signingKey, HMAC_ALGORITHM));
            return HEX.formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to sign transparency log entry", e);
        }
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private String sha256(String data) {
        return HEX.formatHex(sha256Digest().digest(data.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Hash two strings concatenated — avoids intermediate String allocation
     * compared to sha256(left + right).
     */
    private String sha256Pair(String left, String right) {
        MessageDigest digest = sha256Digest();
        digest.update(left.getBytes(StandardCharsets.UTF_8));
        digest.update(right.getBytes(StandardCharsets.UTF_8));
        return HEX.formatHex(digest.digest());
    }

    // DTOs

    public record VerificationResult(boolean valid, String message, TransparencyLogEntry entry) {}

    public record SignedTreeHead(long treeSize, long timestamp, String merkleRoot, String signature) {}

    public record PublicLogEntry(
            String logId,
            String operationType,
            long timestamp,
            String contentHash,
            String merkleRoot,
            boolean clientEncrypted,
            long fileSize
    ) {}
}
