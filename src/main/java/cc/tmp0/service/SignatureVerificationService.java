package cc.tmp0.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Service for verifying Ed25519 digital signatures.
 *
 * Used for the identity-less reputation system:
 * - Sender generates Ed25519 keypair in browser
 * - Uploads are signed with private key
 * - Server verifies signature to ensure authenticity
 * - Recipients can see: "Signed by the same sender as previous upload"
 *
 * No user IDs, no login, no tracking - just cryptographic proof of same sender.
 */
@Service
@Slf4j
public class SignatureVerificationService {

    private static final String SIGNING_MESSAGE_PREFIX = "tmp0.cc:upload:";
    private static final String ALGORITHM = "Ed25519";

    // Cached KeyFactory — getInstance() is synchronized and expensive per-call
    private static final KeyFactory ED25519_KEY_FACTORY;
    static {
        try { ED25519_KEY_FACTORY = KeyFactory.getInstance(ALGORITHM); }
        catch (java.security.NoSuchAlgorithmException e) { throw new RuntimeException("Ed25519 not available", e); }
    }

    // Pre-computed X.509 SubjectPublicKeyInfo header for Ed25519 raw keys
    private static final byte[] X509_ED25519_PREFIX = new byte[] {
            0x30, 0x2a,                   // SEQUENCE, 42 bytes
            0x30, 0x05,                   // SEQUENCE, 5 bytes
            0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112 (Ed25519)
            0x03, 0x21, 0x00              // BIT STRING, 33 bytes, no unused bits
    };

    /**
     * Verify an upload signature.
     *
     * @param publicKeyBase64 Base64-encoded Ed25519 public key (raw 32 bytes)
     * @param signatureBase64 Base64-encoded signature
     * @param fileHash SHA-256 hash of the uploaded file
     * @return true if signature is valid
     */
    public boolean verifyUploadSignature(String publicKeyBase64, String signatureBase64, String fileHash) {
        if (publicKeyBase64 == null || signatureBase64 == null || fileHash == null) {
            return false;
        }

        // Cheap shape check before the expensive curve operation — rejects garbage
        // without ever entering the JCE
        if (!isValidPublicKey(publicKeyBase64) || !isValidSignature(signatureBase64)) {
            log.debug("Upload signature rejected: malformed key or signature");
            return false;
        }

        try {
            String message = formatSigningMessage(fileHash);
            return verifySignature(publicKeyBase64, signatureBase64, message);
        } catch (Exception e) {
            log.warn("Signature verification failed: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Verify an Ed25519 signature.
     *
     * @param publicKeyBase64 Base64-encoded Ed25519 public key (raw 32 bytes)
     * @param signatureBase64 Base64-encoded signature
     * @param message The message that was signed
     * @return true if signature is valid
     */
    public boolean verifySignature(String publicKeyBase64, String signatureBase64, String message) {
        try {
            byte[] publicKeyBytes = Base64.getDecoder().decode(publicKeyBase64);
            byte[] signatureBytes = Base64.getDecoder().decode(signatureBase64);
            byte[] messageBytes = message.getBytes(java.nio.charset.StandardCharsets.UTF_8);

            // Ed25519 raw public key is 32 bytes — wrap in X.509 format
            // If already X.509 encoded, use directly
            PublicKey publicKey;
            if (publicKeyBytes.length == 32) {
                publicKey = createEd25519PublicKeyFromRaw(publicKeyBytes);
            } else {
                X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
                publicKey = ED25519_KEY_FACTORY.generatePublic(keySpec);
            }

            Signature sig = Signature.getInstance(ALGORITHM);
            sig.initVerify(publicKey);
            sig.update(messageBytes);

            return sig.verify(signatureBytes);

        } catch (Exception e) {
            log.debug("Signature verification error: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Create an Ed25519 public key from raw 32-byte format.
     * Java requires X.509 encoding, so we wrap the raw key.
     */
    private PublicKey createEd25519PublicKeyFromRaw(byte[] rawPublicKey) throws Exception {
        if (rawPublicKey.length != 32) {
            throw new IllegalArgumentException("Ed25519 public key must be 32 bytes");
        }

        byte[] x509Key = new byte[X509_ED25519_PREFIX.length + 32];
        System.arraycopy(X509_ED25519_PREFIX, 0, x509Key, 0, X509_ED25519_PREFIX.length);
        System.arraycopy(rawPublicKey, 0, x509Key, X509_ED25519_PREFIX.length, 32);

        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(x509Key);
        return ED25519_KEY_FACTORY.generatePublic(keySpec);
    }

    /**
     * Format the message to be signed for uploads.
     * Uses a domain prefix to prevent signature reuse attacks.
     */
    public String formatSigningMessage(String fileHash) {
        return SIGNING_MESSAGE_PREFIX + fileHash;
    }

    /**
     * Get a shortened fingerprint of a public key for display.
     * Example: "MCow...AQAB" or "ABC1...XYZ2"
     */
    public String getPublicKeyFingerprint(String publicKeyBase64) {
        if (publicKeyBase64 == null || publicKeyBase64.length() < 12) {
            return null;
        }
        return publicKeyBase64.substring(0, 4) + "..." +
               publicKeyBase64.substring(publicKeyBase64.length() - 4);
    }

    /**
     * Validate public key format (basic validation).
     */
    public boolean isValidPublicKey(String publicKeyBase64) {
        if (publicKeyBase64 == null || publicKeyBase64.isEmpty()) {
            return false;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(publicKeyBase64);
            // Raw Ed25519 public key is 32 bytes
            // X.509 encoded is 44 bytes
            return decoded.length == 32 || decoded.length == 44;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Validate signature format (basic validation).
     */
    public boolean isValidSignature(String signatureBase64) {
        if (signatureBase64 == null || signatureBase64.isEmpty()) {
            return false;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(signatureBase64);
            // Ed25519 signature is always 64 bytes
            return decoded.length == 64;
        } catch (Exception e) {
            return false;
        }
    }
}
