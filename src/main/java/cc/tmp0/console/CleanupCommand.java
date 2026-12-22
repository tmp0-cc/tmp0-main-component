package cc.tmp0.console;

import cc.tmp0.config.ScheduledTasks;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;

import static cc.tmp0.console.ShellFormatter.*;

@Component
@RequiredArgsConstructor
public class CleanupCommand {

    private final ScheduledTasks scheduledTasks;

    @Command(name = "cleanup", description = "Manually trigger cleanup of expired files and snippets", group = "Server")
    public String runCleanup() {
        Instant start = Instant.now();
        scheduledTasks.cleanupExpiredFiles();
        Duration elapsed = Duration.between(start, Instant.now());

        return success(String.format("Cleanup completed in %d ms. Expired files and snippets have been removed.",
                elapsed.toMillis()));
    }
}
