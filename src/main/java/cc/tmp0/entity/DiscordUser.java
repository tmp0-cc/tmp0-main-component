package cc.tmp0.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;

import java.time.LocalDateTime;

@Entity
// Not a second index next to the column's own "unique": Hibernate folds the two into the one
// constraint idx_discord_id, which is all that keeps an account from existing twice.
@Table(name = "discord_users", indexes = {
    @Index(name = "idx_discord_id", columnList = "discordId", unique = true)
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class DiscordUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // HMAC-SHA256 hash of the raw Discord ID (64 hex chars) — raw ID never stored
    @Column(nullable = false, unique = true, length = 64)
    private String discordId;

    @Column(length = 100)
    private String username;

    // No longer written, and emptied at every start. Discord's avatar address is
    // .../avatars/<raw user id>/<hash>.png: storing it stored the raw ID, in the very row that
    // exists to hold only its HMAC. The dashboard builds the address from the signed-in session
    // instead (DiscordOAuthService.avatarUrl). The column stays so that old rows can be cleared.
    @Column(length = 256)
    private String avatarUrl;

    @Column(nullable = false)
    private LocalDateTime createdAt;

    @Column(nullable = false)
    private LocalDateTime lastLoginAt;

    /**
     * Build a Discord avatar URL from raw (unhashed) Discord ID and avatar hash. For showing
     * to the account itself, never for storing: the address contains the raw ID.
     */
    public static String buildAvatarUrl(String rawDiscordId, String avatarHash) {
        if (avatarHash == null || avatarHash.isEmpty()) {
            int index = (int) (Long.parseUnsignedLong(rawDiscordId) % 5);
            return "https://cdn.discordapp.com/embed/avatars/" + index + ".png";
        }
        String ext = avatarHash.startsWith("a_") ? "gif" : "png";
        return "https://cdn.discordapp.com/avatars/" + rawDiscordId + "/" + avatarHash + "." + ext + "?size=64";
    }
}
