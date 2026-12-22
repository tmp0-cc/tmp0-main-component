package cc.tmp0.util;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * HMAC-SHA256 under one fixed key.
 *
 * <p>Every call takes a fresh {@link Mac}. The services used to keep one per thread in a
 * ThreadLocal, which caches nothing here: each request runs on its own virtual thread
 * (spring.threads.virtual.enabled), so every request built a new Mac anyway and left it behind
 * in the thread's map. Creating one costs about a microsecond.
 */
public final class Hmac {

    private static final String ALGORITHM = "HmacSHA256";
    private static final HexFormat HEX = HexFormat.of();

    private final SecretKeySpec key;

    private Hmac(byte[] key) {
        this.key = new SecretKeySpec(key, ALGORITHM);
    }

    public static Hmac withKey(byte[] key) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("An HMAC key must not be empty");
        }
        return new Hmac(key);
    }

    /**
     * The key from its Base64 configuration value, or a random one for this run when the value
     * is empty. A random key means whatever was signed or hashed before a restart no longer
     * matches afterwards.
     *
     * @param setting the property the key comes from, named in the error for a value that is not Base64
     */
    public static Hmac fromBase64OrRandom(String base64Key, String setting) {
        if (base64Key == null || base64Key.isBlank()) {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            return new Hmac(random);
        }
        try {
            return withKey(Base64.getDecoder().decode(base64Key.strip()));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(setting + " must be Base64 (generate one with: openssl rand -base64 32)", e);
        }
    }

    public byte[] sign(byte[] data) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HmacSHA256 is required by every Java platform", e);
        }
    }

    public byte[] sign(String data) {
        return sign(data.getBytes(StandardCharsets.UTF_8));
    }

    /** The MAC as 64 lower-case hex digits. */
    public String hex(String data) {
        return HEX.formatHex(sign(data));
    }

    /** The MAC as unpadded URL-safe Base64 (43 characters). */
    public String base64Url(String data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sign(data));
    }
}
