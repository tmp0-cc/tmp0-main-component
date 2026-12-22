package cc.tmp0.security;

import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

@Service
public class FileValidationService {

    // Version header of the E2E format ("E2E" + version 1). Must match crypto.js and the CLI.
    private static final byte[] E2E_HEADER = new byte[]{0x45, 0x32, 0x45, 0x01};
    // Header, salt, IV and GCM tag: the smallest blob the format can produce
    private static final int E2E_MIN_SIZE = E2E_HEADER.length + 16 + 12 + 16;

    /**
     * Checks what an upload claims about itself. These flags decide which inspections are
     * skipped and the client sets them, so a claim of encryption has to at least look true.
     * The check reads only the public header. It cannot prove that the rest is ciphertext,
     * which is why VirusScanService still scans the blob as received.
     */
    public ValidationResult validateEncryptionClaim(MultipartFile file, boolean clientEncrypted, boolean zeroKnowledge) {
        if (zeroKnowledge && !clientEncrypted) {
            return ValidationResult.invalid("Zero-knowledge uploads must be end-to-end encrypted");
        }
        if (!clientEncrypted) {
            return ValidationResult.valid();
        }
        try {
            if (file.getSize() < E2E_MIN_SIZE || !hasE2eHeader(file)) {
                return ValidationResult.invalid("This upload is marked as end-to-end encrypted, but it is not in the tmp0 E2E format");
            }
        } catch (IOException e) {
            return ValidationResult.invalid("Could not read file");
        }
        return ValidationResult.valid();
    }

    private boolean hasE2eHeader(MultipartFile file) throws IOException {
        try (InputStream is = file.getInputStream()) {
            return Arrays.equals(is.readNBytes(E2E_HEADER.length), E2E_HEADER);
        }
    }

    /**
     * What is wrong with an upload's name, or null. A chunked upload asks this before its
     * first chunk: the name is all that is known then, and a refusal after the last chunk
     * costs the sender the whole upload.
     */
    public static String problemWithName(String filename) {
        // Check filename
        if (filename == null || filename.isBlank()) {
            return "Invalid filename";
        }

        // Sanitize and check for path traversal
        if (filename.contains("..") || filename.contains("/") || filename.contains("\\")) {
            return "Invalid filename characters";
        }

        return null;
    }

    public ValidationResult validate(MultipartFile file) {
        String nameProblem = problemWithName(file.getOriginalFilename());
        if (nameProblem != null) {
            return ValidationResult.invalid(nameProblem);
        }

        // Check for empty files
        if (file.getSize() == 0) {
            return ValidationResult.invalid("Empty files not allowed");
        }

        return ValidationResult.valid();
    }

    public record ValidationResult(boolean isValid, String message) {
        private static final ValidationResult VALID = new ValidationResult(true, null);

        public static ValidationResult valid() {
            return VALID;
        }

        public static ValidationResult invalid(String message) {
            return new ValidationResult(false, message);
        }
    }
}
