package cc.tmp0.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;

import java.time.LocalDateTime;

@Entity
// snippetId needs no index here: the unique constraint on the column already is one
// (existing databases: DROP INDEX IF EXISTS idx_snippet_id;)
@Table(name = "snippets", indexes = {
    @Index(name = "idx_snippet_expires_at", columnList = "expiresAt"),
    @Index(name = "idx_snippet_max_downloads", columnList = "maxDownloads,downloadCount"),
    @Index(name = "idx_snippet_discord_user_id", columnList = "discordUserId")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Snippet {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 12)
    private String snippetId;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String content;

    @Column(nullable = false, length = 50)
    private String language;

    @Column(length = 255)
    private String title;

    @Column(nullable = false)
    private Integer lineCount;

    @Column(nullable = false)
    private Integer charCount;

    private String passwordHash;

    private Integer maxDownloads;

    @Column(nullable = false)
    @Builder.Default
    private Integer downloadCount = 0;

    @Column(nullable = false)
    @Builder.Default
    private Integer viewCount = 0;

    @Column(nullable = false)
    private LocalDateTime uploadedAt;

    @Column(nullable = false)
    private LocalDateTime expiresAt;

    // HMAC-SHA256 hash of Discord user ID (optional)
    @Column(length = 64)
    private String discordUserId;

    // Secret delete token: 32 random characters, stored as issued (see UploadedFile.deleteToken)
    @Column(length = 64)
    private String deleteToken;

    // Client-side encrypted
    @Column(nullable = false)
    @Builder.Default
    private Boolean clientEncrypted = false;

    // Burn after reading - snippet is deleted after first successful view
    // Note: nullable=true to allow Hibernate to add column to existing tables
    @Column(nullable = true)
    @Builder.Default
    private Boolean burnAfterReading = false;

    public boolean isExpired() {
        return LocalDateTime.now().isAfter(expiresAt);
    }

    public boolean hasReachedMaxDownloads() {
        return maxDownloads != null && downloadCount >= maxDownloads;
    }

    public boolean isPasswordProtected() {
        return passwordHash != null && !passwordHash.isEmpty();
    }

    public boolean isClientEncrypted() {
        return clientEncrypted != null && clientEncrypted;
    }

    public boolean isBurnAfterReading() {
        return burnAfterReading != null && burnAfterReading;
    }
}
