package cc.tmp0.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;

import java.time.LocalDateTime;

@Entity
// fileId needs no index here: the unique constraint on the column already is one. The second
// one this used to declare can be dropped from an existing database by hand:
//   DROP INDEX IF EXISTS idx_uploaded_file_id;
@Table(name = "uploaded_files", indexes = {
    @Index(name = "idx_uploaded_expires_at", columnList = "expiresAt"),
    @Index(name = "idx_uploaded_at", columnList = "uploadedAt"),
    @Index(name = "idx_scan_status", columnList = "scanStatus"),
    @Index(name = "idx_file_hash", columnList = "fileHash"),
    @Index(name = "idx_uploaded_max_downloads", columnList = "maxDownloads,downloadCount"),
    @Index(name = "idx_expires_scan", columnList = "expiresAt,scanStatus"),
    @Index(name = "idx_discord_user_id", columnList = "discordUserId")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UploadedFile {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 12)
    private String fileId;

    @Column(nullable = false, length = 255)
    private String originalFileName;

    @Column(nullable = false, length = 100)
    private String storedFileName;

    @Column(nullable = false)
    private Long fileSize;

    @Column(nullable = false)
    private String contentType;

    private String passwordHash;

    private Integer maxDownloads;

    @Column(nullable = false)
    @Builder.Default
    private Integer downloadCount = 0;

    @Column(nullable = false)
    @Builder.Default
    private Integer viewCount = 0;

    @Column(length = 1000)
    private String note;

    @Column(nullable = false)
    private LocalDateTime uploadedAt;

    @Column(nullable = false)
    private LocalDateTime expiresAt;

    // Zero-knowledge: No IP addresses stored
    // Only minimal metadata required for service operation

    // Abuse flagging (for DMCA/legal compliance only)
    private Boolean flagged;

    // End-to-end encryption flag (client-side encrypted with Argon2id + AES-256-GCM)
    @Column(nullable = false)
    @Builder.Default
    private Boolean clientEncrypted = false;

    // SHA-256 of the content as stored and served, which is what recipients verify after
    // downloading. For E2E uploads this is the hash of the ciphertext.
    @Column(length = 64)
    private String fileHash;

    // SHA-256 of the bytes exactly as received, for the blocklist. Differs from fileHash when
    // metadata was stripped. Deliberately not exposed publicly: it fingerprints the original,
    // metadata included, which is what stripping is meant to get rid of.
    @Column(length = 64)
    private String originalHash;

    // Virus scan status: PENDING, CLEAN, INFECTED, ERROR, SKIPPED
    @Column(length = 20)
    @Builder.Default
    private String scanStatus = "PENDING";

    // Virus name if infected
    @Column(length = 255)
    private String scanResult;

    // Timestamp of scan completion
    private LocalDateTime scannedAt;

    // Secret delete token: 32 random characters, stored as issued so that the owner's data
    // export can include it. Whoever can read this table can delete files with it.
    @Column(length = 64)
    private String deleteToken;

    // Burn after reading - file is deleted after first successful download/view
    // Note: nullable=true to allow Hibernate to add column to existing tables
    @Column(nullable = true)
    @Builder.Default
    private Boolean burnAfterReading = false;

    // HMAC-SHA256 hash of Discord user ID (optional, for logged-in users)
    @Column(length = 64)
    private String discordUserId;

    // Identity-less Reputation System (Ed25519 signatures)
    // Enables "same sender" verification without user accounts

    // Ed25519 public key of the sender (Base64 encoded, 44 chars)
    // Recipients can verify: "Signed by the same sender as previous upload"
    @Column(length = 64)
    private String senderPublicKey;

    // Ed25519 signature of the file hash (Base64 encoded, ~88 chars)
    // Proves the sender with the corresponding private key uploaded this file
    @Column(length = 128)
    private String uploadSignature;

    // Whether the signature was verified on upload
    @Column(nullable = true)
    @Builder.Default
    private Boolean signatureVerified = false;

    // Smart File Policies - Executable Isolation & MIME validation

    // Whether the file was detected as executable and isolated
    @Column(nullable = true)
    @Builder.Default
    private Boolean isolated = false;

    // Whether the file is detected as executable
    @Column(nullable = true)
    @Builder.Default
    private Boolean executable = false;

    // Detected MIME type from content analysis (may differ from declared)
    @Column(length = 100)
    private String detectedMimeType;

    // Whether there's a MIME type mismatch (declared vs detected)
    @Column(nullable = true)
    @Builder.Default
    private Boolean mimeTypeMismatch = false;

    // Executable category (windows_binary, unix_script, java_archive, etc.)
    @Column(length = 50)
    private String executableType;

    // Risk level: low, medium, high
    @Column(length = 10)
    private String riskLevel;

    public boolean isExpired() {
        return LocalDateTime.now().isAfter(expiresAt);
    }

    public boolean hasReachedMaxDownloads() {
        return maxDownloads != null && downloadCount >= maxDownloads;
    }

    public boolean isPasswordProtected() {
        // Server-side password protection (legacy)
        return passwordHash != null && !passwordHash.isEmpty();
    }

    public boolean isClientEncrypted() {
        return clientEncrypted != null && clientEncrypted;
    }

    public boolean isBurnAfterReading() {
        return burnAfterReading != null && burnAfterReading;
    }

    /**
     * Check if this upload has a valid signature.
     */
    public boolean isSigned() {
        return senderPublicKey != null && !senderPublicKey.isEmpty() &&
               uploadSignature != null && !uploadSignature.isEmpty();
    }

    /**
     * Check if signature was verified.
     */
    public boolean isSignatureVerified() {
        return signatureVerified != null && signatureVerified;
    }

    /**
     * Check if file is isolated (executable detected).
     */
    public boolean isIsolated() {
        return isolated != null && isolated;
    }

    /**
     * Check if file is executable.
     */
    public boolean isExecutable() {
        return executable != null && executable;
    }

    /**
     * Check if there's a MIME type mismatch.
     */
    public boolean hasMimeTypeMismatch() {
        return mimeTypeMismatch != null && mimeTypeMismatch;
    }
}
