package cc.tmp0.console;

import cc.tmp0.security.AbuseDetectionService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class AbuseCommand {

    private final AbuseDetectionService abuseDetectionService;

    private static final int ABUSE_THRESHOLD = 100;
    private static final int BLOCK_DURATION = 900;

    @Command(name = {"abuse", "score"}, description = "Check abuse score for an IP hash", group = "Security")
    public String score(
            @Option(longName = "ip", shortName = 'i', required = true,
                    description = "IP hash to check") String ipHash) {
        int score = abuseDetectionService.getAbuseScore(ipHash);
        boolean blocked = abuseDetectionService.isBlocked(ipHash);
        long remaining = abuseDetectionService.getRemainingBlockTime(ipHash);

        var sb = new StringBuilder();
        sb.append(header("Abuse Score Check"));
        sb.append(keyValue("IP Hash:", dim(truncate(ipHash, 24)), 14));
        sb.append(keyValue("Score:", score + " / " + ABUSE_THRESHOLD, 14));
        sb.append(keyValue("Status:", blocked ? red("BLOCKED") : green("OK"), 14));
        if (blocked) {
            sb.append(keyValue("Remaining:", formatDuration(remaining), 14));
        }

        sb.append("\n");
        sb.append("  ").append(progressBar(score * 100.0 / ABUSE_THRESHOLD, 30)).append("\n\n");

        sb.append(subheader("Score Thresholds"));
        sb.append(keyValue("Failed auth:", "+15 points", 20));
        sb.append(keyValue("Duplicate content:", "+10 points", 20));
        sb.append(keyValue("Scanning:", "+8 points", 20));
        sb.append(keyValue("Rapid upload:", "+5 points", 20));
        sb.append(keyValue("Rate limit hit:", "+3 points", 20));
        sb.append(keyValue("Block at:", ABUSE_THRESHOLD + " points (" + formatDuration(BLOCK_DURATION) + " block)", 20));
        return sb.toString();
    }

    @Command(name = {"abuse", "test"}, description = "Simulate adding abuse points (for testing)", group = "Security")
    public String test(
            @Option(longName = "ip", shortName = 'i', required = true,
                    description = "IP hash") String ipHash,
            @Option(longName = "type", shortName = 't', required = true,
                    description = "Type: auth|upload|duplicate|scan|ratelimit") String type) {
        switch (type.toLowerCase()) {
            case "auth" -> abuseDetectionService.recordFailedAuth(ipHash);
            case "upload" -> abuseDetectionService.recordRapidUpload(ipHash);
            case "duplicate" -> abuseDetectionService.recordDuplicateContent(ipHash);
            case "scan" -> abuseDetectionService.recordScanning(ipHash);
            case "ratelimit" -> abuseDetectionService.recordRateLimitHit(ipHash);
            default -> {
                return error("Unknown type: " + type + ". Use: auth, upload, duplicate, scan, ratelimit");
            }
        }

        int newScore = abuseDetectionService.getAbuseScore(ipHash);
        boolean blocked = abuseDetectionService.isBlocked(ipHash);
        return success(String.format("Recorded '%s' for %s. New score: %d/%d%s",
                type, truncate(ipHash, 20), newScore, ABUSE_THRESHOLD,
                blocked ? " " + red("[BLOCKED]") : ""));
    }

    @Command(name = {"abuse", "cleanup"}, description = "Trigger abuse cache cleanup", group = "Security")
    public String abuseCleanup() {
        abuseDetectionService.cleanup();
        return success("Abuse detection cache cleanup triggered.");
    }

    private String formatDuration(long seconds) {
        if (seconds < 0) return "until restart";
        if (seconds == 0) return "0s";
        long min = seconds / 60;
        long sec = seconds % 60;
        if (min > 0) return min + "m " + sec + "s";
        return sec + "s";
    }
}
