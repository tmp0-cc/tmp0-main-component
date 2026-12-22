package cc.tmp0.console;

import cc.tmp0.entity.UploadedFile;
import cc.tmp0.repository.UploadedFileRepository;
import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.VirusScanService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.format.DateTimeFormatter;
import java.util.List;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class SecurityCommand {

    private final VirusScanService virusScanService;
    private final AbuseDetectionService abuseDetectionService;
    private final UploadedFileRepository fileRepository;

    @Value("${app.clamav.enabled:true}")
    private boolean clamavEnabled;

    @Value("${app.clamav.host:localhost}")
    private String clamavHost;

    @Value("${app.clamav.port:3310}")
    private int clamavPort;

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    @Command(name = {"scan", "status"}, description = "Show ClamAV virus scanner status", group = "Security")
    public String scanStatus() {
        var sb = new StringBuilder();
        sb.append(header("ClamAV Scanner Status"));
        sb.append(keyValue("Enabled:", clamavEnabled ? green("YES") : red("NO"), 14));
        sb.append(keyValue("Host:", clamavHost + ":" + clamavPort, 14));

        if (clamavEnabled) {
            boolean reachable = virusScanService.ping();
            sb.append(keyValue("Reachable:", reachable ? green("YES") : red("NO"), 14));
        }

        return sb.toString();
    }

    @Command(name = {"infected", "list"}, description = "List all files flagged as infected", group = "Security")
    public String infectedList() {
        List<UploadedFile> infected = fileRepository.findByScanStatus("INFECTED");

        if (infected.isEmpty()) {
            return info("No infected files found.");
        }

        var sb = new StringBuilder();
        sb.append(header("Infected Files"));
        sb.append(tableHeader("%-14s %-30s %10s %-16s %s",
                "ID", "Filename", "Size", "Scanned", "Virus"));

        for (UploadedFile f : infected) {
            sb.append(String.format("%-14s %-30s %10s %-16s %s%n",
                    cyan(f.getFileId()),
                    truncate(f.getOriginalFileName(), 30),
                    formatBytes(f.getFileSize()),
                    dim(f.getScannedAt() != null ? f.getScannedAt().format(FMT) : "N/A"),
                    red(f.getScanResult() != null ? f.getScanResult() : "unknown")));
        }

        sb.append(tableFooter(String.format("Total: %d infected files", infected.size())));
        return sb.toString();
    }

    @Command(name = {"abuse", "check"}, description = "Check abuse score for an IP hash", group = "Security")
    public String abuseCheck(@Option(longName = "ip", shortName = 'i', required = true, description = "IP hash to check") String ipHash) {
        int score = abuseDetectionService.getAbuseScore(ipHash);
        boolean blocked = abuseDetectionService.isBlocked(ipHash);
        long remainingBlock = abuseDetectionService.getRemainingBlockTime(ipHash);

        var sb = new StringBuilder();
        sb.append(header("Abuse Check: " + ipHash));
        sb.append(keyValue("Score:", score + " / 100", 14));
        sb.append(keyValue("Blocked:", blocked ? red("YES") : green("no"), 14));
        if (blocked) {
            sb.append(keyValue("Remaining:", remainingBlock < 0 ? "until restart" : remainingBlock + "s", 14));
        }
        return sb.toString();
    }
}
