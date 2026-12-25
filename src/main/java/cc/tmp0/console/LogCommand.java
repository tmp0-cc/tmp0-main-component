package cc.tmp0.console;

import cc.tmp0.service.TransparencyLogService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Map;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class LogCommand {

    private final TransparencyLogService transparencyLogService;

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Command(name = {"log", "stats"}, description = "Show transparency log statistics", group = "Transparency")
    public String logStats() {
        Map<String, Long> opStats = transparencyLogService.getStatistics();
        var head = transparencyLogService.getSignedTreeHead();

        var sb = new StringBuilder();
        sb.append(header("Transparency Log Statistics"));
        sb.append(keyValue("Tree Size:", String.format("%,d", head.treeSize()), 14));

        sb.append("\n");
        sb.append(subheader("Operations"));

        for (var entry : opStats.entrySet()) {
            sb.append(keyValue(entry.getKey() + ":", String.format("%,d", entry.getValue()), 14));
        }

        return sb.toString();
    }

    @Command(name = {"log", "head"}, description = "Show Signed Tree Head (Merkle Root)", group = "Transparency")
    public String head() {
        var head = transparencyLogService.getSignedTreeHead();

        var sb = new StringBuilder();
        sb.append(header("Signed Tree Head"));
        sb.append(keyValue("Tree Size:", head.treeSize(), 14));
        sb.append(keyValue("Merkle Root:", dim(String.valueOf(head.merkleRoot())), 14));
        sb.append(keyValue("Timestamp:", dim(formatTimestamp(head.timestamp())), 14));
        sb.append(keyValue("Signature:", dim(String.valueOf(head.signature())), 14));
        return sb.toString();
    }

    @Command(name = {"log", "verify"}, description = "Verify a transparency log entry", group = "Transparency")
    public String logVerify(@Option(longName = "id", shortName = 'i', required = true, description = "Log ID to verify") String logId) {
        var result = transparencyLogService.verifyEntry(logId);

        if (result.valid()) {
            return success("VALID: " + result.message());
        } else {
            return error("INVALID: " + result.message());
        }
    }

    @Command(name = {"log", "verify-file"}, description = "Verify transparency log for a file", group = "Transparency")
    public String verifyFile(@Option(longName = "id", completionProvider = "fileIdCompletion", shortName = 'i', required = true, description = "File ID to verify") String fileId) {
        var result = transparencyLogService.verifyFile(fileId);

        var sb = new StringBuilder();
        sb.append(header("Transparency Log Verification: " + fileId));
        sb.append(keyValue("Status:", colorizeStatus(result.valid() ? "VALID" : "INVALID"), 14));
        sb.append(keyValue("Message:", result.message(), 14));

        if (result.entry() != null) {
            var e = result.entry();
            sb.append("\n");
            sb.append(subheader("Entry Details"));
            sb.append(keyValue("Log ID:", cyan(e.getLogId()), 14));
            sb.append(keyValue("Operation:", e.getOperationType(), 14));
            sb.append(keyValue("Timestamp:", dim(formatTimestamp(e.getTimestamp())), 14));
            sb.append(keyValue("Entry Hash:", dim(e.getEntryHash()), 14));
            sb.append(keyValue("Merkle Root:", dim(e.getMerkleRoot()), 14));
        }

        return sb.toString();
    }

    @Command(name = {"log", "recent"}, description = "Show recent transparency log entries", group = "Transparency")
    public String recent(@Option(longName = "limit", shortName = 'n', defaultValue = "20", description = "Max entries to show") int limit) {
        var entries = transparencyLogService.getPublicLog(Math.min(limit, 100));

        if (entries.isEmpty()) {
            return info("No log entries found.");
        }

        var sb = new StringBuilder();
        sb.append(header("Recent Log Entries"));
        sb.append(tableHeader("%-8s %-9s %9s  %-19s  %s",
                "Type", "Encrypted", "Size", "Timestamp", "Content Hash"));

        for (var e : entries) {
            sb.append(left(e.operationType(), 8)).append(' ')
                    .append(left(e.clientEncrypted() ? colorizeFlag("E2EE") : dim("plain"), 9)).append(' ')
                    .append(right(formatBytes(e.fileSize()), 9)).append("  ")
                    .append(dim(formatTimestamp(e.timestamp()))).append("  ")
                    .append(dim(truncateHash(e.contentHash()))).append('\n');
        }

        sb.append(tableFooter(String.format("Showing %d entries", entries.size())));
        return sb.toString();
    }

    private String formatTimestamp(long epochMillis) {
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(epochMillis), ZoneId.systemDefault()).format(FMT);
    }

    private String truncateHash(String hash) {
        if (hash == null) return "N/A";
        if (hash.length() <= 24) return hash;
        return hash.substring(0, 12) + "..." + hash.substring(hash.length() - 8);
    }
}
