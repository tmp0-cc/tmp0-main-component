package cc.tmp0.security;

import cc.tmp0.util.Hmac;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Component;

import java.security.Principal;
import java.time.Duration;

/**
 * HMAC-SHA256 hasher for Discord user IDs.
 * Ensures raw Discord IDs are never stored in the database — only irreversible
 * keyed hashes are persisted. Without the server secret, the original Discord ID
 * cannot be recovered from a database dump.
 */
@Component
public class DiscordIdHasher {

    @Value("${app.discord.hmac-secret:}")
    private String configuredSecret;

    private volatile Hmac hmac;

    // Cache: raw discordId → HMAC hash (avoids recomputation within same session)
    private final Cache<String, String> hashCache = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterAccess(Duration.ofMinutes(10))
            .build();

    @PostConstruct
    public void init() {
        hmac = Hmac.fromBase64OrRandom(configuredSecret, "DISCORD_HMAC_SECRET");
    }

    /**
     * Hash a raw Discord ID using HMAC-SHA256.
     * Returns a 64-character hex string that cannot be reversed without the server secret.
     */
    public String hash(String rawDiscordId) {
        if (rawDiscordId == null) return null;
        return hashCache.get(rawDiscordId, hmac::hex);
    }

    /**
     * Extract raw Discord ID from an OAuth2 principal and return its HMAC hash.
     * Returns null if the principal is not a Discord OAuth2 token.
     */
    public String getHashedDiscordId(Principal principal) {
        if (principal instanceof OAuth2AuthenticationToken token) {
            String rawId = token.getPrincipal().getAttribute("id");
            return hash(rawId);
        }
        return null;
    }
}
