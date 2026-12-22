package cc.tmp0.security;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.entity.UploadedFile;
import cc.tmp0.event.FileUploadedEvent;
import cc.tmp0.repository.UploadedFileRepository;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.*;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Service for scanning files with ClamAV antivirus.
 * Communicates with clamd daemon via TCP socket.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class VirusScanService {

    private final UploadedFileRepository fileRepository;
    private final cc.tmp0.service.AnalyticsService analyticsService;
    private final FileEncryptionService encryptionService;
    private final cc.tmp0.service.BlobStore blobStore;
    private final PlatformTransactionManager transactionManager;

    @Value("${app.clamav.enabled:true}")
    private boolean enabled;

    @Value("${app.clamav.host:localhost}")
    private String clamavHost;

    @Value("${app.clamav.port:3310}")
    private int clamavPort;

    @Value("${app.clamav.timeout:30000}")
    private int timeout;

    @Value("${app.clamav.max-scan-size:26214400}")
    private long maxScanSize;

    // Scan status constants
    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_CLEAN = "CLEAN";
    public static final String STATUS_INFECTED = "INFECTED";
    public static final String STATUS_ERROR = "ERROR";
    public static final String STATUS_SKIPPED = "SKIPPED";

    private static final String E2E_NOT_SCANNABLE = "End-to-end encrypted: contents cannot be scanned";

    // A failed scan is tried again after this long, as is a pending one that seems to have got
    // lost. The pending wait is longer because a large file can legitimately still be scanning.
    private static final Duration ERROR_RETRY_AFTER = Duration.ofMinutes(5);
    private static final Duration PENDING_STUCK_AFTER = Duration.ofMinutes(10);
    private static final int MAX_RETRIES_PER_RUN = 20;

    // Pre-allocated byte arrays for ClamAV protocol commands
    private static final byte[] PING_CMD = "PING\n".getBytes(StandardCharsets.UTF_8);
    private static final byte[] INSTREAM_CMD = "nINSTREAM\n".getBytes(StandardCharsets.UTF_8);
    private static final byte[] ZERO_CHUNK = {0, 0, 0, 0};

    // Singleton clean result — avoids allocation per scan
    private static final ScanResult CLEAN_RESULT = new ScanResult(STATUS_CLEAN, null, null);

    @PostConstruct
    public void init() {
        if (enabled) {
            log.info("ClamAV virus scanning enabled ({}:{}, timeout={}ms, max-scan-size={}MB)",
                    clamavHost, clamavPort, timeout, maxScanSize / 1024 / 1024);
            // Test connection on startup
            try {
                if (ping()) {
                    log.info("ClamAV connection successful");
                } else {
                    log.error("ClamAV is not responding at {}:{}. New uploads cannot be downloaded until it is. "
                            + "Set CLAMAV_ENABLED=false to run without virus scanning.", clamavHost, clamavPort);
                }
            } catch (Exception e) {
                log.error("Cannot connect to ClamAV at {}:{} - {}. New uploads cannot be downloaded until it is reachable. "
                        + "Set CLAMAV_ENABLED=false to run without virus scanning.", clamavHost, clamavPort, e.getMessage());
            }
        } else {
            log.info("ClamAV virus scanning is disabled");
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Scans again what has no verdict yet. Failed scans hold their download back, so without
     * this the files uploaded during a scanner outage would stay unavailable for good. The
     * scanner is pinged first so an ongoing outage costs one connection attempt per run rather
     * than decrypting a batch of files for nothing.
     *
     * @return number of files scanned again
     */
    public int retryUnfinishedScans() {
        if (!enabled) {
            return 0;
        }
        LocalDateTime now = LocalDateTime.now();
        List<String> fileIds = fileRepository.findFileIdsAwaitingScanRetry(
                now, now.minus(ERROR_RETRY_AFTER), now.minus(PENDING_STUCK_AFTER), MAX_RETRIES_PER_RUN);
        if (fileIds.isEmpty()) {
            return 0;
        }
        if (!ping()) {
            log.warn("{} or more files are waiting for a virus scan, but ClamAV is not responding", fileIds.size());
            return 0;
        }
        fileIds.forEach(this::scanFileAsync);
        log.info("Retried the virus scan of {} files", fileIds.size());
        return fileIds.size();
    }

    /**
     * Ping ClamAV daemon to check if it's running.
     */
    public boolean ping() {
        if (!enabled) return false;

        try (Socket socket = createSocket();
             OutputStream out = socket.getOutputStream();
             InputStream in = socket.getInputStream()) {

            out.write(PING_CMD);
            out.flush();

            // Read single-line response immediately instead of readAllBytes()
            // which blocks until socket closes or timeout fires
            String result = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).readLine();
            return result != null && "PONG".equals(result.trim());

        } catch (Exception e) {
            log.debug("ClamAV ping failed: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Triggered after the upload transaction commits, so the file is guaranteed
     * to exist in the database. No more Thread.sleep hacks needed.
     */
    @TransactionalEventListener
    @Async
    public void onFileUploaded(FileUploadedEvent event) {
        scanFileAsync(event.fileId());
    }

    /**
     * Scan a file asynchronously after upload.
     * Updates the database with scan results.
     */
    public void scanFileAsync(String fileId) {
        if (!enabled) {
            updateScanStatus(fileId, STATUS_SKIPPED, "Scanning disabled", LocalDateTime.now());
            return;
        }

        Optional<UploadedFile> optionalFile = fileRepository.findByFileId(fileId);

        if (optionalFile.isEmpty()) {
            log.warn("Cannot scan file {}: not found", fileId);
            return;
        }

        UploadedFile file = optionalFile.get();

        // Skip files that are too large
        if (file.getFileSize() > maxScanSize) {
            log.info("File {} skipped: size {} exceeds max scan size {}",
                    fileId, file.getFileSize(), maxScanSize);
            updateScanStatus(fileId, STATUS_SKIPPED,
                    file.isClientEncrypted() ? E2E_NOT_SCANNABLE : "File too large for scanning", LocalDateTime.now());
            return;
        }

        try {
            // Decrypted straight into the scanner's socket. This used to go through a
            // plaintext copy in the system temp directory, on top of the one the
            // decryption itself wrote: a 500 MB upload cost a gigabyte of temporary
            // plaintext on disk before clamd saw the first byte.
            ScanResult result;
            try (InputStream decrypted = encryptionService.decrypt(blobStore.open(file.getStoredFileName()))) {
                result = scan(decrypted);
            } catch (NoSuchFileException e) {
                log.error("Cannot scan file {}: encrypted file not found", fileId);
                updateScanStatus(fileId, STATUS_ERROR, "File not found", LocalDateTime.now());
                return;
            }

            if (result.isClean() && file.isClientEncrypted()) {
                // Ciphertext always comes back clean, so this says nothing about the contents
                // and must not be presented as "no threats detected". The scan only catches
                // files that are labelled as encrypted but are not.
                log.info("File {} scanned as received: end-to-end encrypted", fileId);
                updateScanStatus(fileId, STATUS_SKIPPED, E2E_NOT_SCANNABLE, LocalDateTime.now());
            } else if (result.isClean()) {
                log.info("File {} scanned: CLEAN", fileId);
                updateScanStatus(fileId, STATUS_CLEAN, null, LocalDateTime.now());
            } else if (result.isInfected()) {
                log.warn("File {} scanned: INFECTED with {}", fileId, result.getVirusName());
                updateScanStatus(fileId, STATUS_INFECTED, result.getVirusName(), LocalDateTime.now());
                // Virus name is the scanner's own signature label, not user data.
                analyticsService.record(AnalyticsEventType.VIRUS_BLOCKED, result.getVirusName());

                // SEC-4: Auto-delete infected file from storage. The row is kept on
                // purpose so the uploader still gets "virus detected" instead of a
                // bare 404; getTotalStorageUsed() excludes INFECTED rows so those
                // now-empty bytes do not permanently inflate the used quota.
                blobStore.deleteAsync(file.getStoredFileName());
                log.info("Infected file {} queued for secure deletion", fileId);
            } else {
                log.warn("File {} scan error: {}", fileId, result.getError());
                updateScanStatus(fileId, STATUS_ERROR, result.getError(), LocalDateTime.now());
            }

        } catch (Exception e) {
            log.error("Error scanning file {}: {}", fileId, e.getMessage());
            updateScanStatus(fileId, STATUS_ERROR, e.getMessage(), LocalDateTime.now());
        }
    }

    /**
     * Scan a file using ClamAV's INSTREAM command.
     */
    public ScanResult scanFile(Path filePath) {
        try (InputStream fileIn = Files.newInputStream(filePath)) {
            return scan(fileIn);
        } catch (IOException e) {
            return ScanResult.error("Cannot read file: " + e.getMessage());
        }
    }

    /**
     * Sends everything the stream delivers to ClamAV (INSTREAM) and returns its verdict.
     * The stream is read to its end but not closed.
     */
    public ScanResult scan(InputStream content) {
        if (!enabled) {
            return ScanResult.skipped("Scanning disabled");
        }

        try (Socket socket = createSocket();
             OutputStream out = new BufferedOutputStream(socket.getOutputStream(), 72 * 1024);
             InputStream in = socket.getInputStream()) {

            // Send INSTREAM command
            out.write(INSTREAM_CMD);
            out.flush();

            // Send file in chunks (ClamAV protocol: 4-byte big-endian length + data)
            byte[] buffer = new byte[65536]; // 64KB for better TCP streaming throughput
            int bytesRead;
            while ((bytesRead = content.read(buffer)) != -1) {
                if (bytesRead == 0) {
                    continue;
                }
                // Write chunk length (4 bytes, big-endian)
                out.write((bytesRead >> 24) & 0xFF);
                out.write((bytesRead >> 16) & 0xFF);
                out.write((bytesRead >> 8) & 0xFF);
                out.write(bytesRead & 0xFF);
                // Write chunk data
                out.write(buffer, 0, bytesRead);
            }

            // Send zero-length chunk to signal end
            out.write(ZERO_CHUNK);
            out.flush();

            // Read single-line response immediately instead of readAllBytes()
            // which blocks until socket closes or timeout fires
            String result = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).readLine();
            return parseResult(result != null ? result.trim() : null);

        } catch (SocketTimeoutException e) {
            log.warn("ClamAV scan timeout");
            return ScanResult.error("Scan timeout");
        } catch (IOException e) {
            log.error("ClamAV connection error: {}", e.getMessage());
            return ScanResult.error("Connection error: " + e.getMessage());
        }
    }

    /**
     * Parse ClamAV response.
     * Format: "stream: OK" or "stream: VirusName FOUND"
     */
    private ScanResult parseResult(String response) {
        if (response == null || response.isEmpty()) {
            return ScanResult.error("Empty response from ClamAV");
        }

        // Remove "stream: " prefix if present
        String result = response;
        if (result.startsWith("stream: ")) {
            result = result.substring(8);
        }

        if (result.equals("OK")) {
            return ScanResult.clean();
        } else if (result.endsWith(" FOUND")) {
            String virusName = result.substring(0, result.length() - 6).trim();
            return ScanResult.infected(virusName);
        } else if (result.contains("ERROR")) {
            return ScanResult.error(result);
        } else {
            return ScanResult.error("Unknown response: " + result);
        }
    }

    private Socket createSocket() throws IOException {
        Socket socket = new Socket(clamavHost, clamavPort);
        socket.setSoTimeout(timeout);
        return socket;
    }

    /** Width of uploaded_files.scan_result. */
    private static final int MAX_RESULT_LENGTH = 255;

    public void updateScanStatus(String fileId, String status, String result, LocalDateTime scannedAt) {
        // An exception message can be any length; cut too long, the update itself would fail
        // and leave the file waiting for a verdict
        String stored = result != null && result.length() > MAX_RESULT_LENGTH
                ? result.substring(0, MAX_RESULT_LENGTH) : result;
        new TransactionTemplate(transactionManager).executeWithoutResult(tx ->
                fileRepository.updateScanStatus(fileId, status, stored, scannedAt)
        );
    }

    /**
     * Check if ClamAV is available and responding.
     */
    public boolean isAvailable() {
        return enabled && ping();
    }

    /**
     * Get human-readable scan status message.
     */
    public static String getStatusMessage(String status, String scanResult) {
        if (status == null) status = STATUS_PENDING;

        return switch (status) {
            case STATUS_CLEAN -> "No threats detected";
            case STATUS_INFECTED -> "Threat detected: " + (scanResult != null ? scanResult : "Unknown malware");
            // scanResult stays out of this: it holds raw errors for the admin console, and this
            // text is public
            case STATUS_ERROR -> "Scan could not be completed. It will be tried again.";
            case STATUS_SKIPPED -> scanResult != null ? scanResult : "Scan skipped";
            case STATUS_PENDING -> "Scan in progress...";
            default -> "Unknown status";
        };
    }

    /**
     * Scan result wrapper.
     */
    public static class ScanResult {
        private final String status;
        private final String virusName;
        private final String error;

        private ScanResult(String status, String virusName, String error) {
            this.status = status;
            this.virusName = virusName;
            this.error = error;
        }

        public static ScanResult clean() {
            return CLEAN_RESULT;
        }

        public static ScanResult infected(String virusName) {
            return new ScanResult(STATUS_INFECTED, virusName, null);
        }

        public static ScanResult error(String error) {
            return new ScanResult(STATUS_ERROR, null, error);
        }

        public static ScanResult skipped(String reason) {
            return new ScanResult(STATUS_SKIPPED, null, reason);
        }

        public boolean isClean() {
            return STATUS_CLEAN.equals(status);
        }

        public boolean isInfected() {
            return STATUS_INFECTED.equals(status);
        }

        public String getStatus() {
            return status;
        }

        public String getVirusName() {
            return virusName;
        }

        public String getError() {
            return error;
        }
    }
}
