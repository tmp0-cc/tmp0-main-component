package cc.tmp0.dto;

import lombok.Data;

@Data
public class UploadRequest {
    private String password;
    private Integer maxDownloads;
    private String storageTime; // 1h, 6h, 12h, 1d, 7d, 30d
    private String note;
    private boolean clientEncrypted; // E2E encrypted on client with Argon2id + AES-256-GCM
    private boolean burnAfterReading; // Delete file after first successful download
    private boolean zeroKnowledge; // True Zero-Knowledge mode: no plaintext processing, obfuscated metadata

    // Identity-less Reputation System (Ed25519)
    private String senderPublicKey;  // Base64-encoded Ed25519 public key
    private String uploadSignature;  // Base64-encoded signature of file hash

    // Discord user association (set server-side from session, never from client)
    private String discordUserId;

    // Truncated IP hash for log correlation (set server-side, never from client)
    private String clientIpHash;

    /**
     * Factory method to build an UploadRequest from common controller parameters.
     * Eliminates the duplicated request construction in FileController's
     * uploadFile() and completeChunkUpload() methods.
     */
    public static UploadRequest of(
            String password,
            Integer maxDownloads,
            String storageTime,
            String sanitizedNote,
            Boolean clientEncrypted,
            Boolean zeroKnowledge,
            Boolean burnAfterReading,
            String discordUserId,
            String clientIpHash) {

        UploadRequest req = new UploadRequest();
        boolean isClientEncrypted = clientEncrypted != null && clientEncrypted;
        // For client-encrypted files, don't set server-side password
        if (!isClientEncrypted) {
            req.setPassword(password);
        }
        req.setMaxDownloads(maxDownloads);
        req.setStorageTime(storageTime);
        req.setNote(sanitizedNote);
        req.setClientEncrypted(isClientEncrypted);
        req.setZeroKnowledge(zeroKnowledge != null && zeroKnowledge);
        req.setBurnAfterReading(burnAfterReading != null && burnAfterReading);
        req.setDiscordUserId(discordUserId);
        req.setClientIpHash(clientIpHash);
        return req;
    }
}
