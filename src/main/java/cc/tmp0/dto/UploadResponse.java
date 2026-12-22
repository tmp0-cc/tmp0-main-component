package cc.tmp0.dto;

import cc.tmp0.security.HashBlocklistService.BlockedEntry;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class UploadResponse {
    private boolean success;
    private String message;
    private String fileId;
    private String downloadUrl;
    private String deleteToken;
    // SHA-256 of the bytes as the server received them, set on every accepted upload
    private String sha256;
    // Set only when the hash blocklist refused the upload
    private BlockedEntry blocked;

    // Constructor without deleteToken for error responses
    public UploadResponse(boolean success, String message, String fileId, String downloadUrl) {
        this(success, message, fileId, downloadUrl, null, null, null);
    }
}
