package cc.tmp0.service;

import cc.tmp0.util.Hmac;
import cc.tmp0.util.SecureTokenUtil;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Signed download URLs: a link that can be fetched with a plain GET, for a limited time,
 * optionally only from the address it was made for and optionally only once.
 *
 * <p>URL format:
 * {@code /api/v1/signed/download/{fileId}?sig=...&exp=...&nonce=...[&ipb=1][&otu=1]}
 *
 * <p>The signature covers every one of those values, each on its own line and each checked
 * for its shape first. The earlier format joined them with colons and accepted any nonce, so
 * the options could be signed away: a link bound to an address verified for everybody once
 * the address was appended to the nonce, and "one-time" verified without its flag the same
 * way. One-time links were also never remembered, so they worked any number of times.
 */
@Service
@Slf4j
public class SignedUrlService {

    /** Longest lifetime a link can be given. Files themselves live 30 days at most. */
    public static final int MAX_TTL_SECONDS = 7 * 24 * 3600;

    private static final String SIGNATURE_CONTEXT = "tmp0-signed-url-v2";
    private static final Pattern FILE_ID = Pattern.compile("[A-Za-z0-9]{12}");
    /** 16 random bytes as unpadded URL-safe Base64. */
    private static final Pattern NONCE = Pattern.compile("[A-Za-z0-9_-]{22}");

    @Value("${app.signed-url.secret:}")
    private String configuredSecret;

    @Value("${app.signed-url.default-ttl:3600}")
    private int defaultTtlSeconds;

    @Value("${app.signed-url.base-url:}")
    private String configuredBaseUrl;

    private Hmac hmac;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * One-time links that have been used, each remembered until the link itself expires.
     * There is no size bound that could push an entry out: forgetting one would make that
     * link usable again. When {@link #MAX_REDEEMED} are remembered, no further one-time link
     * is redeemed until some have expired; that takes a very large number of them within a
     * week, and failing that way keeps the promise the links make.
     *
     * <p>A restart forgets them all, and also removes every file they pointed to.
     */
    private final Cache<String, Long> redeemedNonces = Caffeine.newBuilder()
            .expireAfter(new Expiry<String, Long>() {
                @Override
                public long expireAfterCreate(String nonce, Long expiresAtSecond, long currentTime) {
                    long seconds = Math.max(1, expiresAtSecond - Instant.now().getEpochSecond() + 1);
                    return Duration.ofSeconds(seconds).toNanos();
                }

                @Override
                public long expireAfterUpdate(String nonce, Long expiresAtSecond, long currentTime, long currentDuration) {
                    return currentDuration;
                }

                @Override
                public long expireAfterRead(String nonce, Long expiresAtSecond, long currentTime, long currentDuration) {
                    return currentDuration;
                }
            })
            .build();

    @PostConstruct
    public void init() {
        if (configuredSecret == null || configuredSecret.isBlank()) {
            log.info("Signed URL service using ephemeral secret");
        }
        hmac = Hmac.fromBase64OrRandom(configuredSecret, "SIGNED_URL_SECRET");
    }

    /**
     * Generate a signed download URL.
     *
     * @param baseUrl     scheme and host the link should start with, used unless
     *                    {@code app.signed-url.base-url} is configured
     * @param ttlSeconds  time to live in seconds (null for the default)
     * @param boundClient the client the link is bound to (as {@code IpUtils.getClientIp}
     *                    gives it), or null for a link that works from anywhere
     * @param oneTimeUse  if true, the link stops working after its first successful download
     * @throws IllegalArgumentException for a malformed file id or a lifetime outside 1 second to 7 days
     */
    public String generateSignedDownloadUrl(String baseUrl, String fileId, Integer ttlSeconds,
                                            String boundClient, boolean oneTimeUse) {
        if (fileId == null || !FILE_ID.matcher(fileId).matches()) {
            throw new IllegalArgumentException("Invalid fileId");
        }
        int ttl = ttlSeconds != null ? ttlSeconds : defaultTtlSeconds;
        if (ttl < 1 || ttl > MAX_TTL_SECONDS) {
            throw new IllegalArgumentException("ttl must be between 1 and " + MAX_TTL_SECONDS + " seconds");
        }
        long expiration = Instant.now().getEpochSecond() + ttl;
        boolean ipBound = boundClient != null && !boundClient.isEmpty();
        String nonce = generateNonce();
        String signature = sign(fileId, expiration, nonce, ipBound ? boundClient : null, oneTimeUse);

        String base = configuredBaseUrl != null && !configuredBaseUrl.isBlank() ? configuredBaseUrl.strip() : baseUrl;
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        // Signature and nonce are URL-safe Base64 and need no escaping
        StringBuilder url = new StringBuilder(base)
                .append("/api/v1/signed/download/").append(fileId)
                .append("?sig=").append(signature)
                .append("&exp=").append(expiration)
                .append("&nonce=").append(nonce);
        if (ipBound) {
            url.append("&ipb=1");
        }
        if (oneTimeUse) {
            url.append("&otu=1");
        }
        return url.toString();
    }

    public int effectiveTtl(Integer ttlSeconds) {
        return ttlSeconds != null ? ttlSeconds : defaultTtlSeconds;
    }

    /**
     * Verify a signed URL. Says nothing about whether a one-time link has been used; see
     * {@link #claimOneTimeUse}.
     *
     * @param client     the requesting client, checked only for links bound to one
     * @param ipBound    the link's {@code ipb} flag
     * @param oneTimeUse the link's {@code otu} flag
     */
    public VerificationResult verifySignedUrl(String fileId, String signature, long expiration, String nonce,
                                              String client, boolean ipBound, boolean oneTimeUse) {
        if (fileId == null || nonce == null || signature == null
                || !FILE_ID.matcher(fileId).matches() || !NONCE.matcher(nonce).matches()) {
            return new VerificationResult(false, "Invalid signature", null);
        }
        long now = Instant.now().getEpochSecond();
        if (now > expiration) {
            return new VerificationResult(false, "URL has expired", null);
        }
        if (ipBound && (client == null || client.isEmpty())) {
            return new VerificationResult(false, "Invalid signature", null);
        }
        String expected = sign(fileId, expiration, nonce, ipBound ? client : null, oneTimeUse);
        if (!SecureTokenUtil.constantTimeEquals(signature, expected)) {
            return new VerificationResult(false, "Invalid signature", null);
        }

        Map<String, Object> metadata = Map.of(
                "fileId", fileId,
                "expiresAt", Instant.ofEpochSecond(expiration).toString(),
                "remainingSeconds", expiration - now,
                "nonce", nonce,
                "ipBound", ipBound,
                "oneTimeUse", oneTimeUse);

        return new VerificationResult(true, "Valid signature", metadata);
    }

    /** How many redeemed one-time links are remembered at most; about 40 MB at the worst. */
    static final int MAX_REDEEMED = 200_000;

    /** No further one-time link can be redeemed for the moment, see {@link #MAX_REDEEMED}. */
    public static final class OneTimeLinksUnavailableException extends RuntimeException {
        OneTimeLinksUnavailableException() {
            super("Too many one-time links have been redeemed recently", null, false, false);
        }
    }

    /**
     * Marks a one-time link as used.
     *
     * @return true for the first caller; false if the link has been redeemed before
     * @throws OneTimeLinksUnavailableException if no more redemptions can be remembered right now
     */
    public boolean claimOneTimeUse(String nonce, long expiration) {
        if (redeemedNonces.estimatedSize() >= MAX_REDEEMED) {
            redeemedNonces.cleanUp(); // drop what has expired before giving up
            if (redeemedNonces.estimatedSize() >= MAX_REDEEMED) {
                if (redeemedNonces.getIfPresent(nonce) != null) {
                    return false;
                }
                throw new OneTimeLinksUnavailableException();
            }
        }
        return redeemedNonces.asMap().putIfAbsent(nonce, expiration) == null;
    }

    /** Gives a claim back when the download it was made for did not happen. */
    public void releaseOneTimeUse(String nonce) {
        redeemedNonces.invalidate(nonce);
    }

    /** True once a one-time link has been redeemed. */
    public boolean isRedeemed(String nonce) {
        return redeemedNonces.getIfPresent(nonce) != null;
    }

    /**
     * Parse signature components from URL
     */
    public Optional<SignatureComponents> parseSignedUrl(String url) {
        try {
            URI uri = URI.create(url);
            String query = uri.getRawQuery();
            String path = uri.getPath();
            if (query == null || path == null) {
                return Optional.empty();
            }

            Map<String, String> params = new HashMap<>();
            for (String param : query.split("&")) {
                String[] pair = param.split("=", 2);
                if (pair.length == 2) {
                    params.put(pair[0], URLDecoder.decode(pair[1], StandardCharsets.UTF_8));
                }
            }

            String signature = params.get("sig");
            String expStr = params.get("exp");
            String nonce = params.get("nonce");
            if (signature == null || expStr == null || nonce == null) {
                return Optional.empty();
            }

            String fileId = path.substring(path.lastIndexOf('/') + 1);
            return Optional.of(new SignatureComponents(fileId, signature, Long.parseLong(expStr), nonce,
                    "1".equals(params.get("ipb")), "1".equals(params.get("otu"))));

        } catch (Exception e) {
            log.debug("Failed to parse signed URL: {}", e.getMessage());
            return Optional.empty();
        }
    }

    // Helper methods

    /**
     * One value per line. None of them can contain a line break: the file id and the nonce are
     * checked against their patterns, and a client is an address.
     */
    private String sign(String fileId, long expiration, String nonce, String boundClient, boolean oneTimeUse) {
        String client = boundClient == null ? "" : boundClient.replace('\n', ' ').replace('\r', ' ');
        return hmac.base64Url(SIGNATURE_CONTEXT + "\n" + fileId + "\n" + expiration + "\n" + nonce + "\n"
                + client + "\n" + (oneTimeUse ? "1" : "0"));
    }

    private String generateNonce() {
        byte[] nonce = new byte[16];
        SECURE_RANDOM.nextBytes(nonce);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
    }

    // DTOs

    public record VerificationResult(boolean valid, String message, Map<String, Object> metadata) {}

    public record SignatureComponents(String fileId, String signature, long expiration, String nonce,
                                      boolean ipBound, boolean oneTimeUse) {}
}
