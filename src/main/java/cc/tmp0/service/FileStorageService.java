package cc.tmp0.service;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.analytics.Dimensions;
import cc.tmp0.config.StorageConfig;
import cc.tmp0.dto.FileInfoResponse;
import cc.tmp0.dto.UploadRequest;
import cc.tmp0.dto.UploadResponse;
import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.security.ClientSignals;
import cc.tmp0.security.FileEncryptionService;
import cc.tmp0.security.FileValidationService;
import cc.tmp0.security.HashBlocklistService;
import cc.tmp0.security.HashBlocklistService.BlockedEntry;
import cc.tmp0.security.UploadPatternService;
import cc.tmp0.security.VirusScanService;
import cc.tmp0.event.FileDeletedEvent;
import cc.tmp0.event.FileDownloadedEvent;
import cc.tmp0.event.FileUploadedEvent;
import cc.tmp0.util.InputSanitizer;
import cc.tmp0.util.SecureTokenUtil;
import cc.tmp0.util.StreamedFile;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.annotation.PostConstruct;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Lazy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

@Service
@RequiredArgsConstructor
@Slf4j
public class FileStorageService {

    private final UploadedFileRepository fileRepository;
    private final StorageConfig storageConfig;
    private final BCryptPasswordEncoder passwordEncoder;
    private final FileEncryptionService encryptionService;
    private final BlobStore blobStore;
    private final ApplicationEventPublisher eventPublisher;
    private final HashBlocklistService hashBlocklistService;
    private final UploadPatternService uploadPatternService;
    private final SignatureVerificationService signatureVerificationService;
    private final FilePolicyService filePolicyService;
    private final MetadataStrippingService metadataStrippingService;
    private final AnalyticsService analyticsService;
    private final PlatformTransactionManager transactionManager;
    private final FileValidationService fileValidationService;
    private final VirusScanService virusScanService;

    @Lazy
    @org.springframework.beans.factory.annotation.Autowired
    private TransparencyLogService transparencyLogService;

    /** Lightweight metadata returned alongside download to avoid extra DB queries */
    public record FileDownloadMetadata(String originalFileName, String contentType, boolean clientEncrypted, long fileSize,
                                       String fileHash, boolean burnAfterReading) {}

    // Caffeine cache for download metadata — access-based TTL since files are immutable after upload
    private final Cache<String, FileDownloadMetadata> downloadMetadataCache = Caffeine.newBuilder()
        .maximumSize(50_000)
        .expireAfterAccess(1, TimeUnit.HOURS)
        .build();

    // Caffeine cache for total storage used — avoids SUM() query per upload check
    private final Cache<String, Long> storageUsedCache = Caffeine.newBuilder()
        .maximumSize(1)
        .expireAfterWrite(10, TimeUnit.SECONDS)
        .build();

    private static final String STORAGE_USED_KEY = "total";

    /** Bytes of uploads that are being stored right now and are not in the database yet. */
    private final AtomicLong uploadsInFlight = new AtomicLong();

    /** Returned for unknown IDs — deliberately never cached, see getDownloadMetadata */
    private static final FileDownloadMetadata UNKNOWN_FILE_METADATA =
        new FileDownloadMetadata("download", "application/octet-stream", false, 0, null, false);

    // Limits of what an upload may say about itself. They follow the columns of
    // uploaded_files: a value that does not fit used to fail the insert, after the file
    // had already been written to disk.
    private static final int MAX_NOTE_LENGTH = 1000;
    private static final int MAX_CONTENT_TYPE_LENGTH = 255;
    private static final int MAX_DETECTED_TYPE_LENGTH = 100;
    private static final int MAX_PUBLIC_KEY_LENGTH = 64;
    private static final int MAX_SIGNATURE_LENGTH = 128;
    /** bcrypt reads 72 bytes and no more, and Spring's encoder refuses longer passwords outright. */
    private static final int MAX_PASSWORD_BYTES = 72;

    @Transactional(readOnly = true)
    public FileDownloadMetadata getDownloadMetadata(String fileId) {
        FileDownloadMetadata cached = downloadMetadataCache.getIfPresent(fileId);
        if (cached != null) {
            return cached;
        }
        // Only cache hits. Caching the fallback would let ID enumeration fill the
        // cache with placeholders and evict entries for files that actually exist.
        return fileRepository.findByFileId(fileId)
            .map(f -> {
                FileDownloadMetadata meta = new FileDownloadMetadata(
                    f.getOriginalFileName(), f.getContentType(), f.isClientEncrypted(), f.getFileSize(),
                    f.getFileHash(), f.isBurnAfterReading());
                downloadMetadataCache.put(fileId, meta);
                return meta;
            })
            .orElse(UNKNOWN_FILE_METADATA);
    }

    /** Local scratch: an upload is encrypted here and then moved to the bucket. */
    private Path uploadPath;

    @PostConstruct
    public void init() {
        uploadPath = Path.of(storageConfig.getUploadDir()).toAbsolutePath().normalize();
        try {
            Files.createDirectories(uploadPath);
            log.info("Upload staging directory created at: {}", uploadPath);
        } catch (IOException e) {
            throw new RuntimeException("Could not create upload directory", e);
        }
    }

    /**
     * Stores an upload: validates it, encrypts it, puts it into the bucket, and records it.
     *
     * <p>The encrypted file is staged on local disk and sent to the bucket in parts while it is
     * still being encrypted ({@link BlobStore.Upload}). It becomes an object only once the content
     * checks have passed. A refused upload is aborted: parts of its ciphertext may already have
     * reached the provider, but it never becomes an object and the parts are discarded.
     *
     * <p>Not @Transactional on purpose. Encrypting 2 GB to disk takes several seconds, and a
     * transaction around all of it held one of the pool's twenty database connections for
     * that whole time: twenty large uploads at once and every other request waited for a
     * connection. Only the insert at the end runs in a transaction now.
     *
     * <p>Whatever happens after the blob has been written and before its row is committed, the
     * blob is removed again. It used to stay behind on several of those paths (a password
     * bcrypt refuses, a note longer than its column, a failed insert), stored but invisible to
     * the storage quota until the hourly orphan sweep: failed uploads were a way to fill the
     * storage past the limit.
     */
    public UploadResponse uploadFile(MultipartFile file, UploadRequest request) {
        if (file.isEmpty()) {
            return new UploadResponse(false, "File is empty", null, null);
        }

        if (file.getSize() > storageConfig.getMaxFileSizeBytes()) {
            return new UploadResponse(false, "File exceeds maximum size of " + storageConfig.getMaxFileSizeHuman(), null, null);
        }

        // Validated here rather than in the controllers: every upload route ends up in this
        // method, so no route can forget the check. Pre-signed uploads used to skip it.
        FileValidationService.ValidationResult validation = fileValidationService.validate(file);
        if (!validation.isValid()) {
            return new UploadResponse(false, validation.message(), null, null);
        }
        validation = fileValidationService.validateEncryptionClaim(
                file, request.isClientEncrypted(), request.isZeroKnowledge());
        if (!validation.isValid()) {
            log.warn("Upload rejected: {}", validation.message());
            analyticsService.record(AnalyticsEventType.UPLOAD_REJECTED, file.getSize(), "invalid-e2e");
            ClientSignals.mark(ClientSignals.Signal.REFUSED);
            return new UploadResponse(false, validation.message(), null, null);
        }
        String problem = problemWith(request);
        if (problem != null) {
            return new UploadResponse(false, problem, null, null);
        }
        // Before anything is written. Which pattern matched stays private: it would tell the sender what to change.
        Optional<UploadPatternService.UploadPattern> pattern = uploadPatternService.match(file, request);
        if (pattern.isPresent()) {
            log.warn("Upload blocked: matches upload pattern '{}' (size: {} bytes, ipHash: {})", pattern.get().name(),
                    file.getSize(), request.getClientIpHash() != null ? request.getClientIpHash() : "n/a");
            analyticsService.record(AnalyticsEventType.UPLOAD_REJECTED, file.getSize(), "pattern");
            ClientSignals.mark(ClientSignals.Signal.REFUSED);
            return new UploadResponse(false, "This upload has been blocked.", null, null);
        }

        String fileId = SecureTokenUtil.generateId();
        String deleteToken = SecureTokenUtil.generateDeleteToken();
        String storedFileName = fileId + "_" + System.currentTimeMillis() + ".enc";
        Path targetLocation = safeResolve(storedFileName);
        BlobStore.Upload upload = null;
        // True from the moment the upload is completed: a lost response may still have stored it
        boolean sentToBucket = false;
        // False until the row that points at the blob is committed
        boolean recorded = false;

        // From here until this upload is stored or given up, its size counts against the
        // quota. Comparing each upload with the stored total alone let any number of them
        // pass together, each one just under the limit by itself.
        long announcedSize = file.getSize();
        long inFlight = uploadsInFlight.addAndGet(announcedSize);

        try {
            if (getStorageUsed() + inFlight > storageConfig.getMaxTotalStorageBytes()) {
                return new UploadResponse(false, "Storage limit reached. Please try again later.", null, null);
            }

            // Start BCrypt password hashing in parallel (CPU-intensive operation)
            // This runs concurrently with metadata stripping and hash computation
            CompletableFuture<String> passwordHashFuture = null;
            if (request.getPassword() != null && !request.getPassword().isEmpty() && !request.isClientEncrypted()) {
                passwordHashFuture = CompletableFuture.supplyAsync(() ->
                                                                       passwordEncoder.encode(request.getPassword()));
            }

            // True Zero-Knowledge mode: skip ALL plaintext processing
            // The server treats the file as an opaque encrypted blob
            boolean isZeroKnowledge = request.isZeroKnowledge();
            boolean inspectContent = !isZeroKnowledge && !request.isClientEncrypted();

            // Only content that metadata stripping will rewrite has to be in memory at once.
            // Everything else, encrypted uploads above all, goes from the request's temp file
            // through the cipher to disk in 64 KB steps. What a file is, is read off its first
            // bytes: a photo keeps its GPS position just as well under the name "upload.bin".
            boolean buffer = inspectContent
                    && file.getSize() <= STREAMING_THRESHOLD_BYTES
                    && metadataStrippingService.appliesTo(
                            headOf(file), file.getContentType(), file.getOriginalFilename(), file.getSize());
            upload = blobStore.upload(storedFileName, targetLocation);
            StoredContent stored = buffer
                    ? storeBuffered(file, upload.output())
                    : storeStreaming(file, upload.output(), inspectContent);
            String fileHash = stored.hash();
            FilePolicyService.PolicyResult policyResult = stored.policy();

            // Content checks run after the blob is written: the streaming path cannot
            // know the hash before it has read the file. Nothing is reachable yet — the
            // database row is created further down — so a rejected upload simply drops
            // the blob it just staged (in the finally block).

            // Checked for every upload. zeroKnowledge and clientEncrypted are unverified client
            // flags, so exempting them would let anyone upload a blocked file by setting one.
            Optional<BlockedEntry> block = findBlock(stored.originalHash(), fileHash);
            if (block.isPresent()) {
                log.warn("Upload blocked: file hash {} is in blocklist", block.get().hash());
                analyticsService.record(AnalyticsEventType.UPLOAD_REJECTED, stored.size(), "blocklist");
                ClientSignals.mark(ClientSignals.Signal.REFUSED);
                return new UploadResponse(false,
                        "This file has been blocked from upload. " + block.get().describe(),
                        null, null, null, null, block.get());
            }

            LocalDateTime expiresAt = SecureTokenUtil.calculateExpiryTime(request.getStorageTime());

            // Verify Ed25519 signature if provided (identity-less reputation)
            boolean signatureVerified = false;
            String senderPublicKey = request.getSenderPublicKey();
            String uploadSignature = request.getUploadSignature();
            if (senderPublicKey != null && senderPublicKey.length() > MAX_PUBLIC_KEY_LENGTH
                    || uploadSignature != null && uploadSignature.length() > MAX_SIGNATURE_LENGTH) {
                // Too long to be a key or a signature; stored, it would not even fit its column
                senderPublicKey = null;
                uploadSignature = null;
            }

            if (senderPublicKey != null && !senderPublicKey.isEmpty() &&
                uploadSignature != null && !uploadSignature.isEmpty()) {
                signatureVerified = signatureVerificationService.verifyUploadSignature(
                    senderPublicKey, uploadSignature, fileHash);
                if (signatureVerified) {
                    log.debug("Upload signature verified for public key: {}...",
                              senderPublicKey.substring(0, Math.min(8, senderPublicKey.length())));
                } else {
                    log.debug("Upload signature verification failed");
                }
            }

            // Wait for password hash if needed (should be done by now due to parallel execution)
            String passwordHash = null;
            if (passwordHashFuture != null) {
                try {
                    passwordHash = passwordHashFuture.get();
                } catch (InterruptedException | ExecutionException e) {
                    log.error("Failed to hash password", e);
                    return new UploadResponse(false, "Failed to process upload", null, null);
                }
            }

            sentToBucket = true;
            upload.complete();
            log.info("File encrypted and stored: {}", storedFileName);

            UploadedFile uploadedFile = UploadedFile.builder()
                .fileId(fileId)
                .originalFileName(SecureTokenUtil.truncateFileName(file.getOriginalFilename(), 255))
                .storedFileName(storedFileName)
                .fileSize(stored.size())
                .contentType(declaredContentType(file))
                // Only store password hash for server-side encrypted files
                .passwordHash(passwordHash)
                .maxDownloads(request.getMaxDownloads())
                .downloadCount(0)
                .note(request.getNote())
                .uploadedAt(LocalDateTime.now())
                .expiresAt(expiresAt)
                .flagged(false)
                .clientEncrypted(request.isClientEncrypted())
                .fileHash(fileHash)
                .originalHash(stored.originalHash())
                // PENDING holds the download back until the scan below has a verdict
                .scanStatus(virusScanService.isEnabled() ? VirusScanService.STATUS_PENDING : VirusScanService.STATUS_SKIPPED)
                .deleteToken(deleteToken)
                .burnAfterReading(request.isBurnAfterReading())
                // Identity-less reputation (Ed25519 signatures)
                .senderPublicKey(senderPublicKey)
                .uploadSignature(uploadSignature)
                .signatureVerified(signatureVerified)
                // Discord user association
                .discordUserId(request.getDiscordUserId())
                // Smart File Policies
                .isolated(policyResult.isIsolated())
                .executable(policyResult.isExecutable())
                .detectedMimeType(truncate(policyResult.getDetectedMimeType(), MAX_DETECTED_TYPE_LENGTH))
                .mimeTypeMismatch(policyResult.hasMimeTypeMismatch())
                .executableType(policyResult.isExecutable() ?
                                    (String) policyResult.getMetadata().get("executableType") : null)
                .riskLevel(policyResult.isExecutable() ?
                               (String) policyResult.getMetadata().get("riskLevel") : "low")
                .build();

            // The one database step. The event is published inside the transaction so that its
            // listener, the virus scan, starts after the commit and finds the row.
            // Encrypted uploads go through the scan too: the scanner sees only what the
            // client sent, so real ciphertext reveals nothing, while a file merely labelled
            // as encrypted gets caught.
            new TransactionTemplate(transactionManager).executeWithoutResult(tx -> {
                fileRepository.save(uploadedFile);
                eventPublisher.publishEvent(new FileUploadedEvent(fileId));
            });
            recorded = true;
            // Keep the quota honest between two refreshes of the cached sum
            storageUsedCache.asMap().computeIfPresent(STORAGE_USED_KEY, (key, used) -> used + stored.size());

            log.info("File uploaded (ID: {}, size: {} bytes, type: {}, burnAfterReading: {}, clientEncrypted: {}, hasPassword: {}, expiresAt: {}, maxDownloads: {}, ipHash: {})",
                    fileId,
                    uploadedFile.getFileSize(),
                    uploadedFile.getContentType(),
                    uploadedFile.isBurnAfterReading(),
                    uploadedFile.isClientEncrypted(),
                    passwordHash != null,
                    expiresAt,
                    request.getMaxDownloads(),
                    request.getClientIpHash() != null ? request.getClientIpHash() : "n/a");

            // Log to transparency log (Certificate Transparency style). After the commit and in
            // a transaction of its own: a problem with the log must not undo the upload.
            try {
                transparencyLogService.logUpload(uploadedFile, fileHash);
            } catch (Exception e) {
                log.warn("Failed to log to transparency log: {}", e.getMessage());
            }

            analyticsService.record(AnalyticsEventType.FILE_UPLOAD, uploadedFile.getFileSize(),
                    Dimensions.extensionOf(uploadedFile.getOriginalFileName()));
            // Encrypted uploads differ byte for byte every time, so only their size can
            // betray a repeat; readable ones are recognised by their content hash.
            boolean encrypted = request.isClientEncrypted() || request.isZeroKnowledge();
            ClientSignals.upload(ClientSignals.UploadKind.FILE, fileId,
                    encrypted ? ClientSignals.sizeFingerprint(uploadedFile.getFileSize())
                            : ClientSignals.contentFingerprint(stored.originalHash()),
                    uploadedFile.getFileSize());

            return new UploadResponse(true, "File uploaded successfully", fileId, "/d/" + fileId, deleteToken,
                    stored.originalHash(), null);

        } catch (ServerBusyException e) {
            log.warn("Upload turned away: {} uploads are being held in memory already", MAX_BUFFERED_UPLOADS);
            return new UploadResponse(false, "The server is busy with other uploads. Please try again in a moment.",
                    null, null);
        } catch (Exception e) {
            log.error("Failed to store file", e);
            return new UploadResponse(false, "Failed to store file", null, null);
        } finally {
            uploadsInFlight.addAndGet(-announcedSize);
            if (upload != null) {
                // Discards an upload that was not completed and deletes the staged ciphertext,
                // plainly, like the request's own (plaintext) temp file
                upload.close();
            }
            if (sentToBucket && !recorded) {
                // Refused or failed after the PUT: nothing points at this blob
                blobStore.deleteAsync(storedFileName);
            }
        }
    }

    /** The first bytes of an upload, by which its format is recognised. */
    private static byte[] headOf(MultipartFile file) throws IOException {
        try (InputStream in = file.getInputStream()) {
            return in.readNBytes(MetadataStrippingService.HEAD_BYTES);
        }
    }

    /** No room to take another upload into memory right now. */
    private static final class ServerBusyException extends RuntimeException {
        ServerBusyException() {
            super("Too many uploads are being held in memory", null, false, false);
        }
    }

    /**
     * What is wrong with the options of an upload, in words for the uploader; null if nothing
     * is. {@link #uploadFile} checks this itself; it is public for callers that would lose
     * something by finding out only then, such as a chunked upload its already-sent chunks.
     */
    public static String problemWith(UploadRequest request) {
        Integer maxDownloads = request.getMaxDownloads();
        if (maxDownloads != null && maxDownloads <= 0) {
            return "Invalid max downloads value";
        }
        String note = request.getNote();
        if (note != null && note.length() > MAX_NOTE_LENGTH) {
            return "The note is too long, keep it under " + MAX_NOTE_LENGTH + " characters";
        }
        String password = request.getPassword();
        if (password != null && !request.isClientEncrypted()
                && password.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES) {
            return "The password is too long, keep it under " + MAX_PASSWORD_BYTES + " bytes";
        }
        return null;
    }

    /** The content type the client declared, or octet-stream for none or an absurd one. */
    private static String declaredContentType(MultipartFile file) {
        String contentType = file.getContentType();
        return contentType == null || contentType.isBlank() || contentType.length() > MAX_CONTENT_TYPE_LENGTH
                ? "application/octet-stream" : contentType;
    }

    private static String truncate(String value, int maxLength) {
        return value != null && value.length() > maxLength ? value.substring(0, maxLength) : value;
    }

    /**
     * Above this size an upload is always streamed to disk. The threshold matches
     * MetadataStrippingService's own 25 MB cut-off: nothing larger is ever rewritten.
     */
    private static final long STREAMING_THRESHOLD_BYTES = 25L * 1024 * 1024;

    /**
     * How many uploads may be in memory at once to have their metadata removed. Each is up
     * to 25 MB and exists two or three times for a moment (as received, as stripped, and for
     * a PDF the parsed document), so the number follows the heap: one per 150 MB, between 2
     * and 16. Without a bound, a burst of photo uploads was a way to exhaust the heap.
     */
    private static final int MAX_BUFFERED_UPLOADS =
            (int) Math.max(2, Math.min(16, Runtime.getRuntime().maxMemory() / (150L * 1024 * 1024)));
    /** How long an upload waits for its turn before it is told that the server is busy. */
    private static final int BUFFERED_UPLOAD_WAIT_SECONDS = 30;
    private final Semaphore bufferedUploads = new Semaphore(MAX_BUFFERED_UPLOADS, true);

    /**
     * What the storage step produced, whichever path ran.
     *
     * @param hash         SHA-256 of the content as stored
     * @param originalHash SHA-256 of the bytes as received, which differs from {@code hash}
     *                     only when metadata was stripped
     */
    private record StoredContent(String hash, String originalHash, long size, FilePolicyService.PolicyResult policy) {}

    /**
     * Uploads whose metadata is stripped (photos, PDFs): buffer once, strip, hash and encrypt
     * from memory. Stripping rewrites the file, so it needs all of it.
     */
    private StoredContent storeBuffered(MultipartFile file, OutputStream target) throws Exception {
        try {
            if (!bufferedUploads.tryAcquire(BUFFERED_UPLOAD_WAIT_SECONDS, TimeUnit.SECONDS)) {
                throw new ServerBusyException();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServerBusyException();
        }
        try {
            byte[] fileBytes = file.getBytes();

            // Taken before stripping: this is what sha256sum reports for the file, so it is the
            // hash a blocklist entry is usually made from.
            String originalHash = hashBlocklistService.computeHash(fileBytes);
            String hash = originalHash;

            // Strip metadata for privacy (EXIF, document properties, etc.)
            byte[] strippedBytes = metadataStrippingService.stripMetadata(
                    fileBytes, file.getContentType(), file.getOriginalFilename());
            if (strippedBytes != fileBytes) {
                log.debug("Metadata stripped ({} bytes -> {} bytes)",
                        fileBytes.length, strippedBytes.length);
                fileBytes = strippedBytes;
                hash = hashBlocklistService.computeHash(fileBytes);
            }

            FilePolicyService.PolicyResult policy =
                    filePolicyService.evaluatePolicy(file.getOriginalFilename(), file.getContentType(), fileBytes);

            encryptionService.encryptFile(new java.io.ByteArrayInputStream(fileBytes), target);
            return new StoredContent(hash, originalHash, fileBytes.length, policy);
        } finally {
            bufferedUploads.release();
        }
    }

    /**
     * Everything else: never materialise the file in the heap. Buffering a 2 GB upload
     * just to hash it was a straight OOM risk with a handful of concurrent uploads, and
     * buffering every upload up to 25 MB, as this did until recently, is the same risk in
     * smaller coin.
     *
     * Policy evaluation reads only the first 64 KB, and hashing rides along with
     * encryption, so the payload is read once end to end. In zero-knowledge mode both
     * hashes are of the ciphertext, not the plaintext.
     */
    private StoredContent storeStreaming(MultipartFile file, OutputStream target, boolean inspectContent) throws Exception {
        FilePolicyService.PolicyResult policy = opaqueBlobPolicy();
        if (inspectContent) {
            try (InputStream head = file.getInputStream()) {
                policy = filePolicyService.evaluatePolicy(
                        file.getOriginalFilename(), file.getContentType(), head);
            }
        }

        try (java.security.DigestInputStream digesting =
                     hashBlocklistService.digestingStream(file.getInputStream())) {
            encryptionService.encryptFile(digesting, target);
            String hash = hashBlocklistService.finishHash(digesting);
            return new StoredContent(hash, hash, file.getSize(), policy);
        }
    }

    /**
     * Both hashes count: the original catches a block made from the file someone reported, the
     * stored one catches the same image re-uploaded with different metadata.
     */
    private Optional<BlockedEntry> findBlock(String originalHash, String storedHash) {
        return hashBlocklistService.find(originalHash).or(() -> hashBlocklistService.find(storedHash));
    }

    /** Policy verdict for blobs the server is not allowed to look inside. */
    private static FilePolicyService.PolicyResult opaqueBlobPolicy() {
        return FilePolicyService.PolicyResult.builder()
                .isolated(false)
                .executable(false)
                .mimeTypeMismatch(false)
                .detectedMimeType("application/octet-stream")
                .build();
    }

    @Transactional(readOnly = true)
    public FileInfoResponse getFileInfo(String fileId) {
        Optional<UploadedFile> optionalFile = fileRepository.findByFileId(fileId);

        if (optionalFile.isEmpty()) {
            return FileInfoResponse.builder()
                .available(false)
                .message("File not found")
                .build();
        }

        UploadedFile file = optionalFile.get();

        if (file.isExpired()) {
            return FileInfoResponse.builder()
                .available(false)
                .message("File has expired")
                .build();
        }

        if (file.hasReachedMaxDownloads()) {
            return FileInfoResponse.builder()
                .available(false)
                .message("Maximum download limit reached")
                .build();
        }

        Optional<BlockedEntry> block = findBlock(file.getOriginalHash(), file.getFileHash());
        if (block.isPresent()) {
            return FileInfoResponse.builder()
                .available(false)
                .message("This file has been blocked. " + block.get().describe())
                .build();
        }

        return FileInfoResponse.builder()
            .fileName(file.getOriginalFileName())
            .fileSize(file.getFileSize())
            .note(file.getNote())
            .passwordRequired(file.isPasswordProtected() || file.isClientEncrypted())
            .clientEncrypted(file.isClientEncrypted())
            .burnAfterReading(file.isBurnAfterReading())
            .available(true)
            .viewCount(file.getViewCount())
            .downloadCount(file.getDownloadCount())
            .maxDownloads(file.getMaxDownloads())
            .expiresAt(file.getExpiresAt())
            .scanStatus(file.getScanStatus())
            .scanResult(publicScanResult(file))
            .scanMessage(VirusScanService.getStatusMessage(file.getScanStatus(), file.getScanResult()))
            .fileHash(file.getFileHash())
            .contentType(file.getContentType())
            // Identity-less reputation (Ed25519 signatures)
            .signed(file.isSigned())
            .signatureVerified(file.isSignatureVerified())
            .senderPublicKey(file.getSenderPublicKey())
            .senderFingerprint(file.isSigned() ?
                                   signatureVerificationService.getPublicKeyFingerprint(file.getSenderPublicKey()) : null)
            // Smart File Policies
            .isolated(file.isIsolated())
            .executable(file.isExecutable())
            .detectedMimeType(file.getDetectedMimeType())
            .mimeTypeMismatch(file.hasMimeTypeMismatch())
            .executableType(file.getExecutableType())
            .riskLevel(file.getRiskLevel())
            .build();
    }

    /**
     * The scan result as far as it is anyone's business. A signature name and the reason a
     * scan was skipped are; the text of a failed scan is not. That one is a raw error for the
     * admin console ("Connection refused: clamav.internal:3310", a path, an exception message),
     * and it used to go out in the public file info next to a status message written
     * carefully to avoid exactly that.
     */
    private static String publicScanResult(UploadedFile file) {
        String status = file.getScanStatus();
        return VirusScanService.STATUS_INFECTED.equals(status) || VirusScanService.STATUS_SKIPPED.equals(status)
                ? file.getScanResult() : null;
    }

    /**
     * Hands out a file's content as a stream that decrypts while it is read.
     *
     * <p>Not @Transactional on purpose: the stream outlives this call by as long as the client
     * takes to receive it. The order is: check without a lock, open the file (which verifies
     * its first segment, so a damaged or foreign file fails here), and only then claim the
     * download in a short locked transaction that re-checks the limits. Concurrent requests
     * for a burn-after-reading or max-downloads file may all open it, but only as many as
     * the limit allows get past the claim; the rest close their stream again.
     *
     * <p>The stored file stays in the bucket until the returned stream is closed, even if it is
     * deleted meanwhile, see {@link cc.tmp0.security.BlobLeases}. The caller has to see to
     * that closing, also when the response is never written ({@link StreamedFile#endWithRequest}).
     */
    public StreamedFile downloadFile(String fileId, String password) {
        UploadedFile file = fileRepository.findByFileId(fileId)
                .orElseThrow(FileDownloadException.FileNotFoundException::new);
        ensureDownloadable(file);

        // Skip server-side password check for client-encrypted files
        // (decryption happens in browser with Argon2id + AES-256-GCM)
        if (file.isPasswordProtected() && !file.isClientEncrypted()) {
            if (password == null || password.isEmpty()) {
                throw new FileDownloadException.PasswordRequiredException();
            }
            if (password.getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES
                    || !passwordEncoder.matches(password, file.getPasswordHash())) {
                throw new FileDownloadException.InvalidPasswordException();
            }
        }

        String storedFileName = file.getStoredFileName();
        InputStream decryptedStream;
        try {
            decryptedStream = encryptionService.decrypt(blobStore.open(storedFileName));
        } catch (NoSuchFileException e) {
            throw new FileDownloadException.FileNotOnDiskException();
        } catch (Exception e) {
            throw new RuntimeException("Error reading file", e);
        }

        try {
            UploadedFile claimed = new TransactionTemplate(transactionManager).execute(tx -> claimDownload(fileId));

            eventPublisher.publishEvent(new FileDownloadedEvent(
                    fileId, claimed.getDownloadCount() + 1, claimed.getMaxDownloads()));

            // Log to transparency log
            try {
                transparencyLogService.logDownload(fileId, claimed.getFileHash(), claimed.getFileSize(), claimed.isClientEncrypted());
            } catch (Exception e) {
                log.warn("Failed to log download to transparency log: {}", e.getMessage());
            }

            analyticsService.record(AnalyticsEventType.FILE_DOWNLOAD, claimed.getFileSize(),
                    Dimensions.extensionOf(claimed.getOriginalFileName()));

            // Burn-after-reading: the row is gone with the claim's commit. The blob is still
            // being read by this very download, so its deletion is only requested here and
            // happens when the stream is closed.
            log.info("Download file (ID: {}, burnAfterReading: {})", fileId, claimed.isBurnAfterReading());
            if (claimed.isBurnAfterReading()) {
                downloadMetadataCache.invalidate(fileId);
                blobStore.deleteAsync(storedFileName);
                analyticsService.record(AnalyticsEventType.FILE_EXPIRE, claimed.getFileSize(), "burn");
                eventPublisher.publishEvent(new FileDeletedEvent(fileId, "burn-after-reading"));
                log.info("Burn-after-reading file deleted (ID: {})", fileId);
            }

            return StreamedFile.of(decryptedStream);

        } catch (RuntimeException e) {
            // Nobody will read the plaintext — close it so the stored file is released
            try {
                decryptedStream.close();
            } catch (IOException closeFailure) {
                e.addSuppressed(closeFailure);
            }
            throw e;
        }
    }

    /**
     * Counts one download under a row lock. Expiry and limits are checked again because the
     * state may have changed while the caller was decrypting.
     *
     * @return the file as it was before this download was counted
     */
    private UploadedFile claimDownload(String fileId) {
        UploadedFile file = fileRepository.findByFileIdWithLock(fileId)
                .orElseThrow(FileDownloadException.FileNotFoundException::new);
        ensureDownloadable(file);

        fileRepository.incrementDownloadCount(fileId);
        if (file.isBurnAfterReading()) {
            fileRepository.delete(file);
        }
        return file;
    }

    private void ensureDownloadable(UploadedFile file) {
        if (file.isExpired()) {
            throw new FileDownloadException.FileExpiredException();
        }

        if (file.hasReachedMaxDownloads()) {
            throw new FileDownloadException.MaxDownloadsReachedException();
        }

        // Block download of virus-infected files
        if ("INFECTED".equals(file.getScanStatus())) {
            throw new FileDownloadException.VirusDetectedException(file.getScanResult());
        }

        // Copies uploaded before the hash was listed must stop being served as well
        findBlock(file.getOriginalHash(), file.getFileHash()).ifPresent(entry -> {
            throw new FileDownloadException.FileBlockedException(entry.describe());
        });

        // Without a verdict there is nothing to serve yet. Allowing it would open a window right
        // after every upload, and let every file through for as long as the scanner is down.
        if (VirusScanService.STATUS_PENDING.equals(file.getScanStatus())) {
            throw new FileDownloadException.ScanNotFinishedException(
                    "The virus scan is still running. Please try again in a moment.", 5);
        }
        if (VirusScanService.STATUS_ERROR.equals(file.getScanStatus())) {
            throw new FileDownloadException.ScanNotFinishedException(
                    "The virus scan could not be completed, so this file cannot be downloaded yet. Please try again later.", 60);
        }
    }

    private static boolean hasPassedScan(UploadedFile file) {
        return VirusScanService.STATUS_CLEAN.equals(file.getScanStatus())
                || VirusScanService.STATUS_SKIPPED.equals(file.getScanStatus());
    }


    /** A preview image, decrypted when it is read, and the image type it must be served as. */
    public record PreviewContent(StreamedFile content, String contentType) {}

    /**
     * Returns a preview stream for image files that are not password protected.
     * Does NOT increment download count - this is purely for preview purposes.
     *
     * @param fileId the file ID
     * @return the decrypted image, or null if not eligible for preview
     */
    public PreviewContent getPreviewStream(String fileId) {
        Optional<UploadedFile> optionalFile = fileRepository.findByFileId(fileId);

        if (optionalFile.isEmpty()) {
            return null;
        }

        UploadedFile file = optionalFile.get();

        // Check if file is available
        if (file.isExpired() || file.hasReachedMaxDownloads() || !hasPassedScan(file)
                || findBlock(file.getOriginalHash(), file.getFileHash()).isPresent()) {
            return null;
        }

        // Only allow preview for files without password protection
        // (neither server-side password nor client-side encryption)
        // Also exclude burn-after-reading files (preview should not bypass the single-view rule),
        // and for the same reason files with a download limit: the preview is the whole image
        // and counts nowhere, so a picture meant for one download could be fetched for ever.
        if (file.isPasswordProtected() || file.isClientEncrypted() || file.isBurnAfterReading()
                || file.getMaxDownloads() != null) {
            return null;
        }

        // Only allow preview for image files (check contentType, detectedMimeType, and file extension)
        String previewType = InputSanitizer.previewImageType(
                file.getContentType(), file.getDetectedMimeType(), file.getOriginalFileName());
        if (previewType == null) {
            return null;
        }

        try {
            // Decrypted while it is sent, like a download. Opened here rather than when the body
            // is written, so a missing file is a 404 and not a broken response; a request that
            // ends in "not modified" has been answered before this is called.
            return new PreviewContent(
                    StreamedFile.of(encryptionService.decrypt(blobStore.open(file.getStoredFileName()))), previewType);

        } catch (NoSuchFileException e) {
            return null;
        } catch (Exception e) {
            log.error("Failed to get preview for file {}", fileId, e);
            return null;
        }
    }

    @Transactional
    public void incrementViewCount(String fileId) {
        // Atomic increment to prevent race condition
        fileRepository.incrementViewCount(fileId);
        analyticsService.record(AnalyticsEventType.FILE_VIEW);
    }

    /**
     * Removes what has expired or used up its downloads: first the rows, in a transaction,
     * and once that is committed the stored files. The other way round, a rollback left rows
     * whose files were already gone.
     */
    public void cleanupExpiredFiles() {
        // Capture time once to ensure consistency between fetch and delete queries
        LocalDateTime now = LocalDateTime.now();
        TransactionTemplate transaction = new TransactionTemplate(transactionManager);

        // Projection query — only fileId and storedFileName are needed to purge
        // storage and cache, so full entities are never hydrated
        List<UploadedFileRepository.FileRef> expired = transaction.execute(tx -> {
            List<UploadedFileRepository.FileRef> refs = fileRepository.findExpiredFileRefs(now);
            // Batch delete from DB in one statement (much faster than individual deletes)
            int expiredCount = fileRepository.deleteExpiredFiles(now);
            if (expiredCount > 0) {
                log.info("Batch deleted {} expired files", expiredCount);
            }
            return refs;
        });
        purgeFromStorageAndCache(expired, "ttl");

        // Also cleanup files that have reached max downloads
        List<UploadedFileRepository.FileRef> exhausted = transaction.execute(tx -> {
            List<UploadedFileRepository.FileRef> refs = fileRepository.findFileRefsReachedMaxDownloads();
            int maxDlCount = refs.isEmpty() ? 0 : fileRepository.deleteByFileIds(
                    refs.stream().map(UploadedFileRepository.FileRef::getFileId).toList());
            if (maxDlCount > 0) {
                log.info("Batch deleted {} files that reached max downloads", maxDlCount);
            }
            return refs;
        });
        purgeFromStorageAndCache(exhausted, "download-limit");
    }

    /**
     * Drops the cached metadata and schedules the encrypted blob for deletion.
     * The cache eviction matters as much as deleting the blob: without it the file name,
     * size and content hash of a deleted file stay readable for up to an hour.
     */
    private void purgeFromStorageAndCache(List<UploadedFileRepository.FileRef> refs, String reason) {
        if (refs == null) {
            return;
        }
        for (UploadedFileRepository.FileRef ref : refs) {
            downloadMetadataCache.invalidate(ref.getFileId());
            // A download of this file that is still running keeps it until it is done
            blobStore.deleteAsync(ref.getStoredFileName());
            // One event per file rather than one per sweep: the sweep runs every five
            // minutes, so a per-sweep count would collapse into a spiky series that
            // says more about the scheduler than about the traffic.
            analyticsService.record(AnalyticsEventType.FILE_EXPIRE, ref.getFileSize(), reason);
        }
    }

    // Files younger than this are never treated as orphans — an upload that has
    // written its blob but not yet committed its row would otherwise be destroyed
    private static final Duration ORPHAN_MIN_AGE = Duration.ofHours(1);

    /**
     * Reconciles the bucket against the database. A blob whose row is gone is a leftover
     * from a failed delete: it would otherwise stay stored forever and stay invisible to
     * the storage quota, which sums fileSize over the DB.
     *
     * @return number of orphaned blobs queued for deletion
     */
    public int sweepOrphanedFiles() {
        // Listed first: a row committed after the listing then counts as known
        Map<String, Instant> stored;
        try {
            stored = blobStore.list();
        } catch (RuntimeException e) {
            log.warn("Orphan sweep failed: {}", e.getMessage());
            return 0;
        }
        Set<String> known = new HashSet<>(fileRepository.findAllStoredFileNames());
        Instant cutoff = Instant.now().minus(ORPHAN_MIN_AGE);
        // Same age limit for multipart uploads an earlier abort failed to remove
        blobStore.abortUnfinished(cutoff);
        int removed = 0;

        for (Map.Entry<String, Instant> file : stored.entrySet()) {
            if (known.contains(file.getKey())) {
                continue;
            }
            if (file.getValue().isAfter(cutoff)) {
                continue; // too fresh to judge — may be an in-flight upload
            }
            blobStore.deleteAsync(file.getKey());
            removed++;
        }

        if (removed > 0) {
            log.info("Orphan sweep removed {} blobs with no database record", removed);
        }
        return removed;
    }

    /**
     * Deletes the row of a file if {@code mayDelete} agrees, in a transaction of its own.
     *
     * @return the deleted file, or null if there was none or it may not be deleted
     */
    private UploadedFile deleteRow(String fileId, java.util.function.Predicate<UploadedFile> mayDelete) {
        return new TransactionTemplate(transactionManager).execute(tx -> {
            Optional<UploadedFile> found = fileRepository.findByFileId(fileId);
            if (found.isEmpty() || !mayDelete.test(found.get())) {
                return null;
            }
            fileRepository.delete(found.get());
            return found.get();
        });
    }

    /** What follows once the row of a deleted file is committed: the log entry, then the blob. */
    private void afterRowDeleted(UploadedFile file) {
        // A concurrent read could have repopulated the cache while the row was being deleted
        downloadMetadataCache.invalidate(file.getFileId());
        storageUsedCache.asMap().computeIfPresent(STORAGE_USED_KEY,
                (key, used) -> Math.max(0, used - (file.getFileSize() != null ? file.getFileSize() : 0)));

        try {
            transparencyLogService.logDeletion(file.getFileId(), file.getFileHash(), file.getFileSize());
        } catch (Exception e) {
            log.warn("Failed to log deletion to transparency log: {}", e.getMessage());
        }

        // In the background, and not before a download that is still running has finished
        blobStore.deleteAsync(file.getStoredFileName());
    }

    /**
     * Securely deletes a file by ID (used for brute force protection)
     */
    public boolean deleteFile(String fileId) {
        downloadMetadataCache.invalidate(fileId);
        UploadedFile file = deleteRow(fileId, any -> true);

        if (file == null) {
            log.warn("Cannot delete file {}: not found in database", fileId);
            return false;
        }

        afterRowDeleted(file);
        eventPublisher.publishEvent(new FileDeletedEvent(fileId, "deleted"));
        analyticsService.record(AnalyticsEventType.FILE_DELETE, file.getFileSize(), "admin");
        // Zero-knowledge: No file details in logs

        return true;
    }

    /**
     * Deletes a file using the secret delete token.
     * Uses constant-time comparison to prevent timing attacks.
     * @return true if deleted, false if token invalid or file not found
     */
    public boolean deleteByToken(String fileId, String token) {
        downloadMetadataCache.invalidate(fileId);
        // Constant-time comparison to prevent timing attacks
        UploadedFile file = deleteRow(fileId, found -> SecureTokenUtil.constantTimeEquals(found.getDeleteToken(), token));

        if (file == null) {
            return false;
        }

        afterRowDeleted(file);
        analyticsService.record(AnalyticsEventType.FILE_DELETE, file.getFileSize(), "owner-token");

        log.info("File deleted by owner (ID: {})", fileId);
        return true;
    }

    @Transactional(readOnly = true)
    public long getStorageUsed() {
        return storageUsedCache.get(STORAGE_USED_KEY, k -> fileRepository.getTotalStorageUsed());
    }

    public long getStorageLimit() {
        return storageConfig.getMaxTotalStorageBytes();
    }

    /**
     * Defense-in-depth: Validates that a resolved path stays within the upload staging directory.
     * Prevents path traversal attacks even if stored filenames somehow get corrupted.
     */
    private Path safeResolve(String fileName) {
        Path resolved = uploadPath.resolve(fileName).normalize();
        if (!resolved.startsWith(uploadPath)) {
            log.error("Path traversal attempt detected! Filename: {}", fileName);
            throw new SecurityException("Invalid file path");
        }
        return resolved;
    }
}
