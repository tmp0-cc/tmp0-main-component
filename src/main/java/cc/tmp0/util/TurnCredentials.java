package cc.tmp0.util;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

/**
 * Short-lived credentials for the TURN relay.
 *
 * <p>The transfer page has to hand its visitors a user name and password for the relay, and
 * whatever is on a page can be read by anyone. A fixed pair is therefore a relay for the whole
 * internet, for as long as nobody changes it. In coturn's {@code use-auth-secret} mode the
 * relay shares one secret with this server instead and accepts any pair made from it: the user
 * name is the time the pair expires, the password an HMAC of that name. A pair copied off the
 * page is worthless an hour later.
 */
public final class TurnCredentials {

    private TurnCredentials() {}

    public record Credential(String username, String password) {}

    /**
     * @param sharedSecret coturn's {@code static-auth-secret}
     * @return {@code <expiry as Unix time>:tmp0} and Base64(HMAC-SHA1(secret, user name)), the
     *         form the relay checks
     */
    public static Credential ephemeral(String sharedSecret, Instant now, Duration lifetime) {
        String username = (now.getEpochSecond() + lifetime.toSeconds()) + ":tmp0";
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(sharedSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
            byte[] signature = mac.doFinal(username.getBytes(StandardCharsets.UTF_8));
            return new Credential(username, Base64.getEncoder().encodeToString(signature));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA1 is required by every Java platform", e);
        }
    }
}
