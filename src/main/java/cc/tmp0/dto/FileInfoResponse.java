package cc.tmp0.dto;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Builder
public class FileInfoResponse {
    private String fileName;
    private Long fileSize;
    private String note;
    private boolean passwordRequired;  // Server-side password (legacy)
    private boolean clientEncrypted;   // E2E encrypted (Argon2id + AES-256-GCM)
    private boolean burnAfterReading;  // Delete after first download
    private boolean available;
    private String message;

    // Statistics
    private Integer viewCount;
    private Integer downloadCount;
    private Integer maxDownloads;

    // Expiration
    private LocalDateTime expiresAt;

    // Virus scan status
    private String scanStatus;      // PENDING, CLEAN, INFECTED, ERROR, SKIPPED
    private String scanResult;      // Virus name if infected, error message if error
    private String scanMessage;     // Human-readable status message

    // File hash (SHA-256)
    private String fileHash;

    // Content type (MIME type)
    private String contentType;

    // Identity-less Reputation System (Ed25519 signatures)
    private boolean signed;              // Whether file has a signature
    private boolean signatureVerified;   // Whether signature was verified on upload
    private String senderPublicKey;      // Base64-encoded Ed25519 public key
    private String senderFingerprint;    // Shortened fingerprint for display (e.g., "ABC1...XYZ2")

    // Smart File Policies
    private boolean isolated;            // Whether file is isolated (executable detected)
    private boolean executable;          // Whether file is executable
    private String detectedMimeType;     // MIME type detected from content
    private boolean mimeTypeMismatch;    // Whether declared and detected MIME types differ
    private String executableType;       // Category of executable (windows_binary, unix_script, etc.)
    private String riskLevel;            // Risk level: low, medium, high
}
