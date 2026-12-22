package cc.tmp0.service;

import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.UploadedFileRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;

/**
 * Crypto Manifest Service
 *
 * Provides public cryptographic information about:
 * - Service-wide encryption parameters
 * - Per-file crypto badges
 * - Transparency and audit capabilities
 *
 * Design principles:
 * - All information is public (no secrets exposed)
 * - Enables independent verification of encryption claims
 * - Provides confidence in zero-knowledge guarantees
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class CryptoManifestService {

    private final UploadedFileRepository fileRepository;

    // E2EE Parameters (must match crypto.js)
    private static final String E2EE_ALGORITHM = "AES-256-GCM";
    private static final String E2EE_KEY_DERIVATION = "Argon2id";
    private static final int ARGON2_TIME_COST = 6;
    private static final int ARGON2_MEMORY_COST_KB = 262144; // 256 MB
    private static final int ARGON2_PARALLELISM = 4;
    private static final int ARGON2_HASH_LENGTH = 32;

    // At-rest encryption parameters
    private static final String AT_REST_ALGORITHM = "AES-256-GCM";
    private static final int AT_REST_KEY_LENGTH = 256;
    private static final int AT_REST_IV_LENGTH = 12;

    private static final String MANIFEST_VERSION = "1.1.0";

    // Cached immutable global manifest — all values are static constants, only "lastUpdated" differs
    // Since this is informational, caching indefinitely is fine (version bump would require restart anyway)
    private volatile Map<String, Object> cachedGlobalManifest;

    /**
     * Get the global crypto manifest
     * Public information about encryption used by the service
     */
    public Map<String, Object> getGlobalManifest() {
        Map<String, Object> cached = cachedGlobalManifest;
        if (cached != null) {
            return cached;
        }
        cached = buildGlobalManifest();
        cachedGlobalManifest = cached;
        return cached;
    }

    private Map<String, Object> buildGlobalManifest() {
        // E2EE parameters
        Map<String, Object> e2eeParams = Map.of(
                "timeCost", ARGON2_TIME_COST,
                "memoryCost", ARGON2_MEMORY_COST_KB / 1024 + " MB",
                "memoryCostKB", ARGON2_MEMORY_COST_KB,
                "parallelism", ARGON2_PARALLELISM,
                "hashLength", ARGON2_HASH_LENGTH);

        Map<String, Object> e2eeSecurity = Map.of(
                "keySpace", "2^256 (AES-256)",
                "authenticationTag", "128-bit GCM tag",
                "ivLength", "96 bits (12 bytes)",
                "saltLength", "128 bits (16 bytes)",
                "gpuResistance", "256 MB memory requirement makes GPU attacks expensive");

        Map<String, Object> e2ee = Map.of(
                "algorithm", E2EE_ALGORITHM,
                "keyDerivation", E2EE_KEY_DERIVATION,
                "description", "End-to-end encryption: password never leaves your device",
                "parameters", e2eeParams,
                "security", e2eeSecurity);

        // At-rest encryption
        Map<String, Object> atRestSecurity = Map.of(
                "keyManagement", "Per-deployment key (configurable) or ephemeral per-session",
                "fileKeys", "One key per file, derived with HKDF-SHA256 from the deployment key and a random 256-bit salt",
                "authenticationTag", "128-bit GCM tag on every segment");

        Map<String, Object> atRest = Map.of(
                "algorithm", AT_REST_ALGORITHM,
                "keyLength", AT_REST_KEY_LENGTH + " bits",
                "ivLength", AT_REST_IV_LENGTH + " bytes",
                "segmentSize", "64 KiB",
                "construction", "STREAM: each segment is sealed on its own, its nonce is its position plus a last-segment flag",
                "description", "All files are encrypted at rest on server, even non-E2EE files",
                "security", atRestSecurity);

        // Transparency features
        Map<String, Object> transparencyFeatures = Map.of(
                "appendOnly", true,
                "chainedHashes", true,
                "inclusionProofs", true,
                "signedTreeHead", true);

        Map<String, Object> transparency = Map.of(
                "enabled", true,
                "hashAlgorithm", "SHA-256",
                "signing", "HMAC-SHA256",
                "merkleTree", true,
                "description", "Certificate Transparency style logging - only hashes are logged, no content",
                "features", transparencyFeatures);

        // Zero-knowledge guarantees
        Map<String, Object> zeroKnowledge = Map.of(
                "ipAddresses", "Never stored (HMAC-SHA256 hashed in memory for rate limiting)",
                "passwords", "Never transmitted for E2EE files",
                "fileContent", "Never readable by server for E2EE files",
                "metadata", "Readable by server, also for E2EE files: name, note, size, type, expiry",
                "logging", "No personal identifiers, only operation hashes");

        // Signed URLs
        Map<String, Object> signedUrls = Map.of(
                "algorithm", "HMAC-SHA256",
                "expiration", "Time-limited (configurable TTL)",
                "purpose", "Secure, time-limited direct access URLs");

        return Map.of(
                "version", MANIFEST_VERSION,
                "service", "tmp0.cc",
                "e2ee", e2ee,
                "atRest", atRest,
                "transparency", transparency,
                "zeroKnowledge", zeroKnowledge,
                "signedUrls", signedUrls);
    }

    /**
     * Get crypto badge for a specific file
     * Public cryptographic information about a single file
     */
    public Optional<Map<String, Object>> getFileCryptoBadge(String fileId) {
        Optional<UploadedFile> optFile = fileRepository.findByFileId(fileId);

        if (optFile.isEmpty()) {
            return Optional.empty();
        }

        UploadedFile file = optFile.get();

        // Use immutable Map.of() where possible to avoid HashMap overhead
        Map<String, Object> integrity = Map.of(
                "algorithm", "SHA-256",
                "hash", file.getFileHash() != null ? file.getFileHash() : "",
                "verified", file.getFileHash() != null);

        Map<String, Object> metadata = Map.of(
                "size", file.getFileSize(),
                "sizeFormatted", formatBytes(file.getFileSize()),
                "contentType", file.getContentType() != null ? file.getContentType() : "",
                "uploadedAt", file.getUploadedAt().toString(),
                "expiresAt", file.getExpiresAt().toString());

        // security map needs HashMap because maxDownloads can be null
        Map<String, Object> security = new HashMap<>(4);
        security.put("passwordProtected", file.isPasswordProtected() || file.isClientEncrypted());
        security.put("burnAfterReading", file.isBurnAfterReading());
        security.put("maxDownloads", file.getMaxDownloads());
        security.put("scanStatus", file.getScanStatus() != null ? file.getScanStatus() : "");

        // Encryption details differ by type
        Map<String, Object> encryption;
        if (file.isClientEncrypted()) {
            encryption = Map.of(
                    "enabled", true,
                    "type", "E2EE",
                    "algorithm", E2EE_ALGORITHM,
                    "keyDerivation", E2EE_KEY_DERIVATION,
                    "parameters", Map.of(
                            "timeCost", ARGON2_TIME_COST,
                            "memoryCost", ARGON2_MEMORY_COST_KB / 1024 + " MB",
                            "parallelism", ARGON2_PARALLELISM),
                    "zeroKnowledge", true,
                    "description", "Content encrypted client-side; server cannot decrypt");
        } else {
            encryption = Map.of(
                    "enabled", true,
                    "type", "Server-Side",
                    "algorithm", AT_REST_ALGORITHM,
                    "keyLength", AT_REST_KEY_LENGTH + " bits",
                    "zeroKnowledge", false,
                    "description", "Encrypted at rest on server");
        }

        Map<String, Object> badge = new HashMap<>(7);
        badge.put("version", "1.0");
        badge.put("fileId", fileId);
        badge.put("timestamp", Instant.now().toString());
        badge.put("encryption", encryption);
        badge.put("integrity", integrity);
        badge.put("metadata", metadata);
        badge.put("security", security);

        // Badge signature (for verification)
        String hash = file.getFileHash() != null ? file.getFileHash() : "null";
        String badgeData = fileId + ":" + hash + ":" + file.getFileSize() + ":" + file.isClientEncrypted();
        badge.put("badgeHash", sha256(badgeData));

        return Optional.of(badge);
    }

    /**
     * Verify a crypto badge
     */
    public boolean verifyCryptoBadge(String fileId, String providedBadgeHash) {
        Optional<UploadedFile> optFile = fileRepository.findByFileId(fileId);

        if (optFile.isEmpty()) {
            return false;
        }

        UploadedFile file = optFile.get();

        String hash = file.getFileHash() != null ? file.getFileHash() : "null";
        String badgeData = fileId + ":" + hash + ":" + file.getFileSize() + ":" + file.isClientEncrypted();

        String expectedHash = sha256(badgeData);
        return providedBadgeHash != null && MessageDigest.isEqual(
                expectedHash.getBytes(StandardCharsets.UTF_8),
                providedBadgeHash.getBytes(StandardCharsets.UTF_8)
        );
    }

    // Helper methods

    private static final HexFormat HEX = HexFormat.of();

    private String sha256(String data) {
        try {
            return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(data.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.2f KB", bytes / 1024.0);
        if (bytes < 1024 * 1024 * 1024) return String.format("%.2f MB", bytes / (1024.0 * 1024));
        return String.format("%.2f GB", bytes / (1024.0 * 1024 * 1024));
    }
}
