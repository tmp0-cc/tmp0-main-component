package cc.tmp0.service;

import lombok.extern.slf4j.Slf4j;
import org.apache.tika.Tika;
import org.springframework.stereotype.Service;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.*;

/**
 * Smart File Policy Service
 *
 * Describes uploaded files. It only labels them and refuses none:
 * - Executable detection: Flags executable files
 * - MIME-type sanity checks: Validates content matches declared type
 * - Risk level: Marks high-risk file types
 */
@Service
@Slf4j
public class FilePolicyService {

    // File extensions that are flagged as executable
    private static final Set<String> EXECUTABLE_EXTENSIONS = Set.of(
            // Windows
            "exe", "dll", "com", "bat", "cmd", "msi", "msp", "msc",
            "pif", "scr", "hta", "cpl", "reg", "vbs", "vbe", "js",
            "jse", "ws", "wsf", "wsc", "wsh", "ps1", "psm1", "psd1",
            // Linux/Unix
            "sh", "bash", "zsh", "ksh", "csh", "fish", "run", "bin",
            "elf", "so", "ko",
            // macOS
            "app", "command", "osx", "pkg", "dmg",
            // Cross-platform
            "jar", "py", "pyw", "pl", "rb", "php", "lua",
            // Office macros
            "docm", "xlsm", "pptm", "dotm", "xltm", "potm",
            // Other risky
            "apk", "ipa", "deb", "rpm", "appimage"
    );

    // Extensions that are always risky regardless of MIME type
    private static final Set<String> HIGH_RISK_EXTENSIONS = Set.of(
            "exe", "dll", "bat", "cmd", "ps1", "vbs", "hta", "scr",
            "jar", "msi", "apk", "sh", "bin"
    );

    // MIME types that indicate executable content
    private static final Set<String> EXECUTABLE_MIME_TYPES = Set.of(
            "application/x-executable",
            "application/x-sharedlib",
            "application/x-msdos-program",
            "application/x-msdownload",
            "application/x-dosexec",
            "application/x-sh",
            "application/x-shellscript",
            "application/x-bat",
            "application/x-msi",
            "application/vnd.microsoft.portable-executable",
            "application/java-archive",
            "application/x-java-archive",
            "application/vnd.android.package-archive",
            "application/x-apple-diskimage"
    );

    // Apache Tika for accurate MIME type detection (replaces manual magic bytes matching)
    private static final Tika TIKA = new Tika();

    // Archive MIME types, which are not marked as high risk
    private static final Set<String> ARCHIVE_MIME_TYPES = Set.of(
            "application/zip",
            "application/x-zip-compressed",
            "application/x-7z-compressed",
            "application/x-rar-compressed",
            "application/vnd.rar",
            "application/x-tar",
            "application/gzip",
            "application/x-gzip",
            "application/x-bzip2",
            "application/x-xz"
    );

    // Magic bytes kept only for executable detection (security-critical; must not depend on Tika's classification)
    // MIME type detection is now handled by Apache Tika which has a comprehensive database of 1400+ types

    // Extension to expected MIME type mapping for sanity checks
    private static final Map<String, Set<String>> EXTENSION_MIME_MAP = new HashMap<>(128);

    static {
        EXTENSION_MIME_MAP.put("pdf", Set.of("application/pdf"));
        EXTENSION_MIME_MAP.put("png", Set.of("image/png"));
        EXTENSION_MIME_MAP.put("jpg", Set.of("image/jpeg"));
        EXTENSION_MIME_MAP.put("jpeg", Set.of("image/jpeg"));
        EXTENSION_MIME_MAP.put("gif", Set.of("image/gif"));
        EXTENSION_MIME_MAP.put("webp", Set.of("image/webp"));
        EXTENSION_MIME_MAP.put("svg", Set.of("image/svg+xml"));
        EXTENSION_MIME_MAP.put("zip", Set.of("application/zip", "application/x-zip-compressed"));
        EXTENSION_MIME_MAP.put("rar", Set.of("application/x-rar-compressed", "application/vnd.rar"));
        EXTENSION_MIME_MAP.put("7z", Set.of("application/x-7z-compressed"));
        EXTENSION_MIME_MAP.put("tar", Set.of("application/x-tar"));
        EXTENSION_MIME_MAP.put("gz", Set.of("application/gzip", "application/x-gzip"));
        EXTENSION_MIME_MAP.put("mp3", Set.of("audio/mpeg", "audio/mp3"));
        EXTENSION_MIME_MAP.put("mp4", Set.of("video/mp4"));
        EXTENSION_MIME_MAP.put("webm", Set.of("video/webm"));
        EXTENSION_MIME_MAP.put("html", Set.of("text/html"));
        EXTENSION_MIME_MAP.put("htm", Set.of("text/html"));
        EXTENSION_MIME_MAP.put("js", Set.of("application/javascript", "text/javascript"));
        EXTENSION_MIME_MAP.put("json", Set.of("application/json"));
        EXTENSION_MIME_MAP.put("xml", Set.of("application/xml", "text/xml"));
        EXTENSION_MIME_MAP.put("txt", Set.of("text/plain"));
        EXTENSION_MIME_MAP.put("css", Set.of("text/css"));
        EXTENSION_MIME_MAP.put("exe", Set.of("application/x-msdownload", "application/x-msdos-program",
                "application/vnd.microsoft.portable-executable", "application/octet-stream"));
        EXTENSION_MIME_MAP.put("dll", Set.of("application/x-msdownload", "application/octet-stream"));
        EXTENSION_MIME_MAP.put("jar", Set.of("application/java-archive", "application/x-java-archive"));
        EXTENSION_MIME_MAP.put("apk", Set.of("application/vnd.android.package-archive"));
        // Additional common types for faster MIME validation (avoids Tika fallback)
        EXTENSION_MIME_MAP.put("bmp", Set.of("image/bmp", "image/x-ms-bmp"));
        EXTENSION_MIME_MAP.put("ico", Set.of("image/x-icon", "image/vnd.microsoft.icon"));
        EXTENSION_MIME_MAP.put("tiff", Set.of("image/tiff"));
        EXTENSION_MIME_MAP.put("tif", Set.of("image/tiff"));
        EXTENSION_MIME_MAP.put("ogg", Set.of("audio/ogg", "video/ogg"));
        EXTENSION_MIME_MAP.put("wav", Set.of("audio/wav", "audio/x-wav"));
        EXTENSION_MIME_MAP.put("flac", Set.of("audio/flac", "audio/x-flac"));
        EXTENSION_MIME_MAP.put("avi", Set.of("video/x-msvideo"));
        EXTENSION_MIME_MAP.put("mkv", Set.of("video/x-matroska"));
        EXTENSION_MIME_MAP.put("mov", Set.of("video/quicktime"));
        EXTENSION_MIME_MAP.put("csv", Set.of("text/csv"));
        EXTENSION_MIME_MAP.put("doc", Set.of("application/msword"));
        EXTENSION_MIME_MAP.put("docx", Set.of("application/vnd.openxmlformats-officedocument.wordprocessingml.document"));
        EXTENSION_MIME_MAP.put("xls", Set.of("application/vnd.ms-excel"));
        EXTENSION_MIME_MAP.put("xlsx", Set.of("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
        EXTENSION_MIME_MAP.put("ppt", Set.of("application/vnd.ms-powerpoint"));
        EXTENSION_MIME_MAP.put("pptx", Set.of("application/vnd.openxmlformats-officedocument.presentationml.presentation"));
        EXTENSION_MIME_MAP.put("woff", Set.of("font/woff"));
        EXTENSION_MIME_MAP.put("woff2", Set.of("font/woff2"));
        EXTENSION_MIME_MAP.put("ttf", Set.of("font/ttf"));
        EXTENSION_MIME_MAP.put("otf", Set.of("font/otf"));
        EXTENSION_MIME_MAP.put("yaml", Set.of("application/x-yaml", "text/yaml"));
        EXTENSION_MIME_MAP.put("yml", Set.of("application/x-yaml", "text/yaml"));
        EXTENSION_MIME_MAP.put("toml", Set.of("application/toml"));
    }

    /**
     * Result of file policy evaluation.
     */
    public static class PolicyResult {
        private final boolean executable;
        private final boolean isolated;
        private final boolean mimeTypeMismatch;
        private final String detectedMimeType;
        private final List<String> warnings;
        private final Map<String, Object> metadata;

        private PolicyResult(Builder builder) {
            this.executable = builder.executable;
            this.isolated = builder.isolated;
            this.mimeTypeMismatch = builder.mimeTypeMismatch;
            this.detectedMimeType = builder.detectedMimeType;
            this.warnings = new ArrayList<>(builder.warnings);
            this.metadata = new HashMap<>(builder.metadata);
        }

        public boolean isExecutable() { return executable; }
        public boolean isIsolated() { return isolated; }
        public boolean hasMimeTypeMismatch() { return mimeTypeMismatch; }
        public String getDetectedMimeType() { return detectedMimeType; }
        public Map<String, Object> getMetadata() { return metadata; }

        public static Builder builder() { return new Builder(); }

        public static class Builder {
            private boolean executable = false;
            private boolean isolated = false;
            private boolean mimeTypeMismatch = false;
            private String detectedMimeType;
            private List<String> warnings = new ArrayList<>();
            private Map<String, Object> metadata = new HashMap<>();

            public Builder executable(boolean executable) { this.executable = executable; return this; }
            public Builder isolated(boolean isolated) { this.isolated = isolated; return this; }
            public Builder mimeTypeMismatch(boolean mimeTypeMismatch) { this.mimeTypeMismatch = mimeTypeMismatch; return this; }
            public Builder detectedMimeType(String detectedMimeType) { this.detectedMimeType = detectedMimeType; return this; }
            public Builder addWarning(String warning) { this.warnings.add(warning); return this; }
            public Builder metadata(String key, Object value) { this.metadata.put(key, value); return this; }
            public PolicyResult build() { return new PolicyResult(this); }
        }
    }

    /**
     * Evaluate file policy for an uploaded file.
     * Passes full byte array to Tika for accurate MIME detection.
     *
     * @param fileName Original file name
     * @param declaredMimeType MIME type declared by client
     * @param fileBytes File content as byte array
     * @return PolicyResult with evaluation details
     */
    public PolicyResult evaluatePolicy(String fileName, String declaredMimeType, byte[] fileBytes) {
        return evaluatePolicyInternal(fileName, declaredMimeType, fileBytes, fileBytes.length);
    }

    /**
     * Evaluate file policy for an uploaded file (stream version for compatibility).
     *
     * @param fileName Original file name
     * @param declaredMimeType MIME type declared by client
     * @param fileContent File content stream (must support mark/reset)
     * @return PolicyResult with evaluation details
     */
    public PolicyResult evaluatePolicy(String fileName, String declaredMimeType, InputStream fileContent) {
        try {
            // Read enough bytes for Tika detection and executable header analysis
            BufferedInputStream bufferedStream = new BufferedInputStream(fileContent);
            bufferedStream.mark(65536);
            byte[] header = new byte[65536]; // 64KB is sufficient for Tika
            // All of it, however many reads that takes; a single read stops wherever the
            // source pauses, which for an upload stored in pieces is the end of the first piece
            int bytesRead = bufferedStream.readNBytes(header, 0, header.length);
            bufferedStream.reset();
            byte[] actualData = bytesRead < header.length ? Arrays.copyOf(header, bytesRead) : header;
            return evaluatePolicyInternal(fileName, declaredMimeType, actualData, bytesRead);
        } catch (IOException e) {
            log.error("Error reading file content for policy evaluation: {}", e.getMessage());
            return PolicyResult.builder()
                    .addWarning("Could not fully evaluate file content")
                    .build();
        }
    }

    /**
     * Internal policy evaluation logic.
     */
    private PolicyResult evaluatePolicyInternal(String fileName, String declaredMimeType, byte[] fileContent, int bytesRead) {
        PolicyResult.Builder result = PolicyResult.builder();
        String extension = getFileExtension(fileName).toLowerCase();

        // 1. Detect actual MIME type from content (via Apache Tika)
        String detectedMimeType = detectMimeType(fileContent, bytesRead);
        result.detectedMimeType(detectedMimeType);

        // 2. Check for executable content (uses first bytes for magic byte checks)
        boolean isExecutable = isExecutableExtension(extension) ||
                               isExecutableMimeType(declaredMimeType) ||
                               isExecutableMimeType(detectedMimeType) ||
                               detectExecutableContent(fileContent, bytesRead);
        result.executable(isExecutable);

        // 3. Executable isolation
        if (isExecutable) {
            result.isolated(true);
            result.addWarning("File identified as executable and will be isolated");
            result.metadata("isolationReason", "executable_detected");
            log.info("Executable file detected (declared: {}, detected: {})",
                    declaredMimeType, detectedMimeType);
        }

        // 4. MIME-type sanity check
        boolean mimeTypeMismatch = checkMimeTypeMismatch(extension, declaredMimeType, detectedMimeType);
        result.mimeTypeMismatch(mimeTypeMismatch);
        if (mimeTypeMismatch) {
            result.addWarning("MIME type mismatch: extension suggests '" + extension +
                    "' but content appears to be '" + detectedMimeType + "'");
            result.metadata("declaredMime", declaredMimeType);
            result.metadata("expectedMime", EXTENSION_MIME_MAP.get(extension));
            log.warn("MIME type mismatch: declared={}, detected={}",
                    declaredMimeType, detectedMimeType);
        }

        // 5. Risk level
        if (isHighRiskExtension(extension) && !isArchive(declaredMimeType)) {
            result.metadata("riskLevel", "high");
        }

        // 6. Double extension detection (e.g., file.pdf.exe)
        if (hasDoubleExtension(fileName)) {
            result.addWarning("File has double extension - potential security risk");
            result.metadata("doubleExtension", true);
            if (isExecutableExtension(getSecondExtension(fileName))) {
                result.isolated(true);
                result.executable(true);
            }
        }

        return result.build();
    }

    /**
     * Detect MIME type from file content using Apache Tika.
     * Tika has a comprehensive database of 1400+ MIME types and handles
     * edge cases (WebP RIFF containers, office formats, etc.) that manual
     * magic byte matching cannot.
     */
    public String detectMimeType(byte[] fileContent, int length) {
        if (fileContent == null || length < 2) {
            return "application/octet-stream";
        }
        try {
            String detected = TIKA.detect(fileContent);
            return detected != null ? detected : "application/octet-stream";
        } catch (Exception e) {
            log.debug("Tika MIME detection failed, falling back to octet-stream: {}", e.getMessage());
            return "application/octet-stream";
        }
    }

    /**
     * Detect if content is executable based on magic bytes.
     */
    private boolean detectExecutableContent(byte[] header, int length) {
        if (length < 2) return false;

        // PE executable (MZ)
        if (header[0] == 0x4D && header[1] == 0x5A) return true;

        // ELF executable
        if (length >= 4 && header[0] == 0x7F && header[1] == 0x45 &&
            header[2] == 0x4C && header[3] == 0x46) return true;

        // Mach-O (macOS)
        if (length >= 4) {
            if ((header[0] == (byte) 0xFE && header[1] == (byte) 0xED &&
                 header[2] == (byte) 0xFA && (header[3] == (byte) 0xCE || header[3] == (byte) 0xCF)) ||
                (header[3] == (byte) 0xFE && header[2] == (byte) 0xED &&
                 header[1] == (byte) 0xFA && (header[0] == (byte) 0xCE || header[0] == (byte) 0xCF))) {
                return true;
            }
        }

        // Shebang (shell scripts)
        if (length >= 2 && header[0] == 0x23 && header[1] == 0x21) return true; // #!

        return false;
    }

    /**
     * Check if extension indicates executable.
     */
    private boolean isExecutableExtension(String extension) {
        // Caller already passes lowercase extension — avoid redundant toLowerCase()
        return EXECUTABLE_EXTENSIONS.contains(extension);
    }

    /**
     * Check if MIME type indicates executable.
     */
    private boolean isExecutableMimeType(String mimeType) {
        return mimeType != null && EXECUTABLE_MIME_TYPES.contains(mimeType.toLowerCase());
    }

    /**
     * Check if extension is high risk.
     */
    private boolean isHighRiskExtension(String extension) {
        // Caller already passes lowercase extension — avoid redundant toLowerCase()
        return HIGH_RISK_EXTENSIONS.contains(extension);
    }

    /**
     * Check if MIME type indicates archive.
     */
    private boolean isArchive(String mimeType) {
        return mimeType != null && ARCHIVE_MIME_TYPES.contains(mimeType.toLowerCase());
    }

    /**
     * Check for MIME type / extension mismatch.
     */
    private boolean checkMimeTypeMismatch(String extension, String declaredMime, String detectedMime) {
        // Caller already passes lowercase extension — avoid redundant toLowerCase()
        Set<String> expectedMimes = EXTENSION_MIME_MAP.get(extension);
        if (expectedMimes == null) {
            return false; // Unknown extension, can't validate
        }

        // Check if detected MIME matches expected for extension
        if (detectedMime != null && !detectedMime.equals("application/octet-stream")) {
            // Allow some flexibility for generic types
            if (expectedMimes.contains(detectedMime)) {
                return false;
            }
            // Check if it's a major type mismatch (e.g., image vs application)
            String firstExpected = expectedMimes.iterator().next();
            int slashIdx1 = firstExpected.indexOf('/');
            int slashIdx2 = detectedMime.indexOf('/');
            String expectedType = slashIdx1 >= 0 ? firstExpected.substring(0, slashIdx1) : firstExpected;
            String detectedType = slashIdx2 >= 0 ? detectedMime.substring(0, slashIdx2) : detectedMime;
            return !expectedType.equals(detectedType);
        }

        return false;
    }

    /**
     * Check for double extension (e.g., file.pdf.exe).
     */
    private boolean hasDoubleExtension(String fileName) {
        if (fileName == null) return false;
        String name = fileName.toLowerCase();
        int lastDot = name.lastIndexOf('.');
        if (lastDot <= 0) return false;

        int secondLastDot = name.lastIndexOf('.', lastDot - 1);
        return secondLastDot > 0;
    }

    /**
     * Get the second extension from a double extension filename.
     */
    private String getSecondExtension(String fileName) {
        if (fileName == null) return "";
        int lastDot = fileName.lastIndexOf('.');
        if (lastDot <= 0) return "";

        int secondLastDot = fileName.lastIndexOf('.', lastDot - 1);
        if (secondLastDot < 0) return "";

        return fileName.substring(secondLastDot + 1, lastDot);
    }

    /**
     * Get file extension from filename.
     */
    private String getFileExtension(String fileName) {
        if (fileName == null || fileName.isEmpty()) {
            return "";
        }
        int dotIndex = fileName.lastIndexOf('.');
        if (dotIndex < 0 || dotIndex == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dotIndex + 1);
    }

    /**
     * Categorize the type of executable.
     */
    private String categorizeExecutable(String extension) {
        return switch (extension.toLowerCase()) {
            case "exe", "dll", "com", "scr", "msi" -> "windows_binary";
            case "bat", "cmd", "ps1", "vbs", "vbe", "wsf" -> "windows_script";
            case "sh", "bash", "zsh", "ksh", "csh" -> "unix_script";
            case "bin", "elf", "so", "ko", "run" -> "unix_binary";
            case "app", "pkg", "dmg" -> "macos_binary";
            case "jar" -> "java_archive";
            case "py", "pyw" -> "python_script";
            case "rb" -> "ruby_script";
            case "pl" -> "perl_script";
            case "php" -> "php_script";
            case "apk" -> "android_package";
            case "ipa" -> "ios_package";
            case "docm", "xlsm", "pptm" -> "office_macro";
            default -> "unknown_executable";
        };
    }
}
