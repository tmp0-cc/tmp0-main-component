package cc.tmp0.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Encryption of stored files.
 *
 * <p><b>Format.</b> A stored file is a header, a random salt and a sequence of segments:
 * <pre>
 * "tmp0enc" 0x02 | salt (32 bytes) | segment 0 | segment 1 | ... | last segment
 * </pre>
 * Each segment is up to 64 KiB of plaintext sealed with AES-256-GCM, followed by its 16-byte
 * tag. The key is derived for this one file, HKDF-SHA256(master key, salt), so no nonce is ever
 * used twice under one key. The nonce of a segment is its number (11 bytes) and one more byte
 * that is 1 for the last segment and 0 for all others. That byte is what makes cutting a file
 * short detectable, and the number is what makes reordering detectable. This is the STREAM
 * construction (Hoang, Reyhanitabar, Rogaway, Vizár 2015), the one age and Tink use.
 *
 * <p><b>Why segments.</b> The previous format sealed a whole file as a single GCM message. The
 * JDK will not release any plaintext of a GCM message before it has checked the tag, so
 * serving a file meant decrypting all of it first: into the heap for small files and into a
 * temporary plaintext file for everything from 4 MB up. Every download of a large file wrote
 * the file to disk a second time, unencrypted, before the first byte went out, and a few
 * simultaneous downloads of 2 GB files could fill the disk. With segments, each 64 KiB is
 * verified and handed on by itself: a download streams from the stored file with two small
 * buffers, starts at once, and nothing decrypted touches the disk.
 *
 * <p>What a reader gets has always passed its tag check. If a file turns out to be damaged
 * somewhere in the middle, the read fails at that point; bytes sent before it were genuine.
 */
@Service
@Slf4j
public class FileEncryptionService {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final int NONCE_BYTES = 12;
    private static final int SALT_BYTES = 32;

    /** Plaintext bytes per segment. */
    static final int SEGMENT_SIZE = 64 * 1024;
    private static final int SEALED_SEGMENT_SIZE = SEGMENT_SIZE + TAG_BYTES;

    /** Seven bytes of name and the format version. */
    private static final byte[] MAGIC = {'t', 'm', 'p', '0', 'e', 'n', 'c', 2};
    static final int HEADER_BYTES = MAGIC.length + SALT_BYTES;

    /** Ties a derived key to this purpose and format; a later format derives different keys. */
    private static final byte[] FILE_KEY_INFO = "tmp0 at-rest file key v2".getBytes(StandardCharsets.US_ASCII);

    private final SecretKey masterKey;
    private final SecureRandom secureRandom = new SecureRandom();

    public FileEncryptionService(@Value("${app.encryption.key:#{null}}") String base64Key) {
        if (base64Key != null && !base64Key.isEmpty()) {
            byte[] keyBytes;
            try {
                keyBytes = Base64.getDecoder().decode(base64Key.strip());
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("ENCRYPTION_KEY must be Base64. "
                        + "Generate a valid key with: openssl rand -base64 32", e);
            }
            if (keyBytes.length != 32) {
                throw new IllegalStateException(
                    "ENCRYPTION_KEY must be exactly 256 bits (32 bytes) when Base64 decoded. " +
                    "Current key is " + keyBytes.length + " bytes. " +
                    "Generate a valid key with: openssl rand -base64 32");
            }
            this.masterKey = new SecretKeySpec(keyBytes, "AES");
            log.info("File encryption initialized with configured key");
        } else {
            // Generate ephemeral key for this session
            // This is acceptable for a temporary file sharing service where:
            // - Files auto-expire within hours/days
            // - StartupCleanupService clears file records and uploads on restart
            // - Client-side encrypted files remain protected by user password
            byte[] keyBytes = new byte[32]; // 256 bits
            secureRandom.nextBytes(keyBytes);
            this.masterKey = new SecretKeySpec(keyBytes, "AES");
            log.info("File encryption initialized with ephemeral session key");
        }
    }

    private static Cipher newCipher() {
        try {
            return Cipher.getInstance(ALGORITHM);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            throw new IllegalStateException("AES/GCM is required by every Java platform", e);
        }
    }

    private SecretKey deriveFileKey(byte[] salt) {
        try {
            KDF hkdf = KDF.getInstance("HKDF-SHA256");
            return hkdf.deriveKey("AES", HKDFParameterSpec.ofExtract()
                    .addIKM(masterKey)
                    .addSalt(salt)
                    .thenExpand(FILE_KEY_INFO, 32));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF-SHA256 is required (Java 25 or later)", e);
        }
    }

    /** Segment number in the first eleven bytes, big-endian, and the last-segment flag in the twelfth. */
    private static byte[] nonce(long segment, boolean last) {
        byte[] nonce = new byte[NONCE_BYTES];
        for (int i = 0; i < Long.BYTES; i++) {
            nonce[NONCE_BYTES - 2 - i] = (byte) (segment >>> (8 * i));
        }
        nonce[NONCE_BYTES - 1] = (byte) (last ? 1 : 0);
        return nonce;
    }

    /**
     * Encrypts everything {@code inputStream} delivers into {@code out}, in one pass and with
     * constant memory. The input is read to its end; neither stream is closed.
     *
     * <p>If this throws, {@code out} holds an unfinished file that the caller has to discard.
     */
    public void encryptFile(InputStream inputStream, OutputStream out) throws IOException {
        byte[] salt = new byte[SALT_BYTES];
        secureRandom.nextBytes(salt);
        SecretKey fileKey = deriveFileKey(salt);
        Cipher cipher = newCipher();

        byte[] current = new byte[SEGMENT_SIZE];
        byte[] next = new byte[SEGMENT_SIZE];
        byte[] sealed = new byte[SEALED_SEGMENT_SIZE];

        try {
            out.write(MAGIC);
            out.write(salt);

            // A segment can only be sealed once it is known whether another one follows,
            // so the input is always read one segment ahead
            int currentLength = inputStream.readNBytes(current, 0, SEGMENT_SIZE);
            for (long segment = 0; ; segment++) {
                int nextLength = currentLength == SEGMENT_SIZE ? inputStream.readNBytes(next, 0, SEGMENT_SIZE) : 0;
                boolean last = nextLength == 0;

                cipher.init(Cipher.ENCRYPT_MODE, fileKey, new GCMParameterSpec(TAG_BITS, nonce(segment, last)));
                int sealedLength = cipher.doFinal(current, 0, currentLength, sealed, 0);
                out.write(sealed, 0, sealedLength);

                if (last) {
                    break;
                }
                byte[] swap = current;
                current = next;
                next = swap;
                currentLength = nextLength;
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Encrypting a segment failed", e);
        } finally {
            Arrays.fill(current, (byte) 0);
            Arrays.fill(next, (byte) 0);
        }
    }

    /**
     * Reads the plaintext of a stored file from {@code source}, its encrypted content. Nothing
     * is decrypted ahead of what is read, apart from the first segment: that one is checked
     * right here, so a file that is not ours, or was sealed under another key, fails now and
     * not in the middle of a response.
     *
     * <p>Closing the returned stream closes {@code source}, and so does a failure here.
     *
     * @throws CorruptBlobException if the file is not in this format or fails authentication
     */
    public InputStream decrypt(InputStream source) throws IOException {
        try {
            return new DecryptingStream(source);
        } catch (IOException | RuntimeException e) {
            try {
                source.close();
            } catch (IOException closeFailure) {
                e.addSuppressed(closeFailure);
            }
            throw e;
        }
    }

    /** The stored file is not in the expected format, was modified, cut short or sealed under another key. */
    public static final class CorruptBlobException extends IOException {
        CorruptBlobException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private final class DecryptingStream extends InputStream {
        private final InputStream source;
        private final SecretKey fileKey;
        private final Cipher cipher = newCipher();
        private final byte[] sealed = new byte[SEALED_SEGMENT_SIZE];
        private final byte[] plain = new byte[SEGMENT_SIZE];

        private int position;
        private int limit;
        private long nextSegment;
        private boolean lastSegmentRead;
        /** The byte read to find out whether a full segment was the last one; -1 if there is none. */
        private int lookahead = -1;
        private boolean closed;

        DecryptingStream(InputStream source) throws IOException {
            this.source = source;

            byte[] header = source.readNBytes(HEADER_BYTES);
            if (header.length != HEADER_BYTES || !Arrays.equals(header, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
                throw new CorruptBlobException("Not a stored file of this format", null);
            }
            this.fileKey = deriveFileKey(Arrays.copyOfRange(header, MAGIC.length, HEADER_BYTES));
            loadSegment();
        }

        private void loadSegment() throws IOException {
            int length = 0;
            if (lookahead >= 0) {
                sealed[0] = (byte) lookahead;
                lookahead = -1;
                length = 1;
            }
            length += source.readNBytes(sealed, length, SEALED_SEGMENT_SIZE - length);

            // Only a full segment can be followed by another one; one more byte tells
            boolean last = true;
            if (length == SEALED_SEGMENT_SIZE) {
                lookahead = source.read();
                last = lookahead < 0;
            }
            // Every segment carries a tag, and only an empty file has an empty segment
            if (length < TAG_BYTES || (length == TAG_BYTES && nextSegment > 0)) {
                throw new CorruptBlobException("Stored file is cut short", null);
            }

            try {
                cipher.init(Cipher.DECRYPT_MODE, fileKey, new GCMParameterSpec(TAG_BITS, nonce(nextSegment, last)));
                limit = cipher.doFinal(sealed, 0, length, plain, 0);
            } catch (AEADBadTagException e) {
                throw new CorruptBlobException("Stored file failed its integrity check at segment " + nextSegment, e);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Decrypting a segment failed", e);
            }
            position = 0;
            nextSegment++;
            lastSegmentRead = last;
        }

        /** @return false at the end of the file */
        private boolean ensureAvailable() throws IOException {
            if (closed) {
                throw new IOException("Stream closed");
            }
            while (position == limit) {
                if (lastSegmentRead) {
                    return false;
                }
                loadSegment();
            }
            return true;
        }

        @Override
        public int read() throws IOException {
            return ensureAvailable() ? plain[position++] & 0xFF : -1;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            java.util.Objects.checkFromIndexSize(offset, length, buffer.length);
            if (length == 0) {
                return 0;
            }
            if (!ensureAvailable()) {
                return -1;
            }
            int count = Math.min(length, limit - position);
            System.arraycopy(plain, position, buffer, offset, count);
            position += count;
            return count;
        }

        /** Whole segments straight to the target, without the small intermediate buffer of the default. */
        @Override
        public long transferTo(OutputStream out) throws IOException {
            long transferred = 0;
            while (ensureAvailable()) {
                out.write(plain, position, limit - position);
                transferred += limit - position;
                position = limit;
            }
            return transferred;
        }

        @Override
        public int available() {
            return closed ? 0 : limit - position;
        }

        @Override
        public void close() throws IOException {
            if (closed) {
                return;
            }
            closed = true;
            Arrays.fill(plain, (byte) 0);
            source.close();
        }
    }
}
