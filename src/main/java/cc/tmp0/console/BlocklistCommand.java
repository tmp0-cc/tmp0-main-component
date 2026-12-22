package cc.tmp0.console;

import cc.tmp0.security.HashBlocklistService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.io.IOException;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class BlocklistCommand {

    private final HashBlocklistService hashBlocklistService;

    @Command(name = {"blocklist", "add"}, description = "Add a SHA-256 hash to the blocklist", group = "Security")
    public String add(
            @Option(longName = "hash", shortName = 'h', required = true, description = "SHA-256 hash to block") String hash,
            @Option(longName = "reason", shortName = 'r', required = true, description = "Reason for blocking, shown to the uploader") String reason) {

        var existing = hashBlocklistService.find(hash);
        if (existing.isPresent()) {
            return warn("Already blocked: " + existing.get().describe());
        }

        try {
            var entry = hashBlocklistService.addToBlocklist(hash, reason);
            return success("Blocked: " + dim(entry.describe()));
        } catch (IllegalArgumentException e) {
            return error(e.getMessage());
        } catch (IOException e) {
            return error("Could not write the blocklist file, the hash is NOT blocked: " + e.getMessage());
        }
    }

    @Command(name = {"blocklist", "list"}, description = "Show current blocklist", group = "Security")
    public String blocklistList() {
        var entries = hashBlocklistService.getEntries();

        if (entries.isEmpty()) {
            return info("Blocklist is empty.");
        }

        var sb = new StringBuilder();
        sb.append(header("Blocklist (" + entries.size() + " blocked hashes)"));
        for (var entry : entries) {
            sb.append("  ").append(dim(entry.describe())).append("\n");
        }
        return sb.toString();
    }

    @Command(name = {"blocklist", "reload"}, description = "Reload blocklist from disk", group = "Security")
    public String reload() {
        int before = hashBlocklistService.getBlockedCount();
        hashBlocklistService.reload();
        int after = hashBlocklistService.getBlockedCount();
        return success(String.format("Blocklist reloaded: %d -> %d hashes", before, after));
    }

    @Command(name = {"blocklist", "check"}, description = "Check if a hash is blocked", group = "Security")
    public String check(@Option(longName = "hash", shortName = 'h', required = true, description = "SHA-256 hash to check") String hash) {
        return hashBlocklistService.find(hash)
                .map(entry -> red("BLOCKED: " + entry.describe()))
                .orElseGet(() -> green("Not blocked: " + hash.toLowerCase()));
    }
}
