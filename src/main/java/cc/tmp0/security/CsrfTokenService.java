package cc.tmp0.security;

import cc.tmp0.util.Hmac;
import cc.tmp0.util.SecureTokenUtil;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.security.Principal;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

/**
 * Tokens that prove a form was served by this application to the person now submitting it.
 *
 * <p>A token is signed for whoever asked for it: a signed-in account or "nobody". It is only
 * accepted from the same one, for an hour, once. That binding is the point. The tokens used to
 * be valid for anybody, and anybody could fetch one from /api/csrf-token, so a page on another
 * site could fetch a token itself and put it into a forged form that a signed-in team member's
 * browser then submitted: the token did not stop cross-site requests at all.
 *
 * <p>Tokens are not stored, only signed, so asking for many cannot push other people's tokens
 * out of a cache (which used to invalidate uploads that were being prepared). What is
 * remembered is the tokens already used, and only until they expire.
 */
@Service
public class CsrfTokenService {

    private static final Duration VALIDITY = Duration.ofHours(1);
    private static final int NONCE_BYTES = 12;
    private static final int PAYLOAD_BYTES = Long.BYTES + NONCE_BYTES;

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final SecureRandom secureRandom = new SecureRandom();

    // A key per run: tokens are meant for the next request, not for after a restart
    private final Hmac hmac = Hmac.fromBase64OrRandom(null, "csrf");

    // Tokens that have been redeemed. If this ever overflows, the oldest can be replayed until
    // they expire, by their owner only; that costs the "sent twice" notice, not the protection.
    private final Cache<String, Boolean> usedTokens = Caffeine.newBuilder()
            .maximumSize(200_000)
            .expireAfterWrite(VALIDITY)
            .build();

    /**
     * @param principal the signed-in user the form is rendered for, or null for an anonymous visitor
     */
    public String generateToken(Principal principal) {
        ByteBuffer payload = ByteBuffer.allocate(PAYLOAD_BYTES);
        payload.putLong(Instant.now().plus(VALIDITY).getEpochSecond());
        byte[] nonce = new byte[NONCE_BYTES];
        secureRandom.nextBytes(nonce);
        payload.put(nonce);

        String encoded = ENCODER.encodeToString(payload.array());
        return encoded + "." + sign(encoded, principal);
    }

    /**
     * @param principal who is submitting the form; must be who the token was generated for
     * @return true exactly once per token
     */
    public boolean validateToken(String token, Principal principal) {
        if (token == null || token.length() > 200) {
            return false;
        }
        int dot = token.indexOf('.');
        if (dot <= 0) {
            return false;
        }
        String encoded = token.substring(0, dot);
        if (!SecureTokenUtil.constantTimeEquals(token.substring(dot + 1), sign(encoded, principal))) {
            return false;
        }

        long expiresAt;
        try {
            byte[] payload = DECODER.decode(encoded);
            if (payload.length != PAYLOAD_BYTES) {
                return false;
            }
            expiresAt = ByteBuffer.wrap(payload).getLong();
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (Instant.now().getEpochSecond() > expiresAt) {
            return false;
        }

        // Atomic: of two submits with the same token only one gets through
        return usedTokens.asMap().putIfAbsent(encoded, Boolean.TRUE) == null;
    }

    private String sign(String encodedPayload, Principal principal) {
        String owner = principal == null || principal.getName() == null ? "" : principal.getName();
        // The payload is Base64 and cannot contain the separator
        return hmac.base64Url(encodedPayload + "\n" + owner);
    }
}
