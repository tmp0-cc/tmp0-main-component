package cc.tmp0.console;

import cc.tmp0.repository.SnippetRepository;
import cc.tmp0.repository.UploadedFileRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Values TAB offers for options, referenced by name from {@link Option#completionProvider()}.
 *
 * <p>Each lookup is a database query on the thread that reads the keyboard, so results are kept for a few
 * seconds: holding TAB must not mean a query per keystroke.
 */
@Configuration
class ConsoleCompletions {

    private static final Duration KEEP = Duration.ofSeconds(3);
    private static final int RECENT = 20;

    @Bean
    ValueProvider fileIdCompletion(UploadedFileRepository files) {
        return cached(() -> files.findRecentFileIds(RECENT));
    }

    @Bean
    ValueProvider snippetIdCompletion(SnippetRepository snippets) {
        return cached(() -> snippets.findRecentSnippetIds(RECENT));
    }

    private static ValueProvider cached(Supplier<List<String>> source) {
        record Entry(long at, List<String> values) {
        }
        AtomicReference<Entry> cache = new AtomicReference<>();
        return prefix -> {
            Entry entry = cache.get();
            long now = System.nanoTime();
            if (entry == null || now - entry.at() > KEEP.toNanos()) {
                entry = new Entry(now, List.copyOf(source.get()));
                cache.set(entry);
            }
            return entry.values().stream().filter(value -> value.startsWith(prefix)).toList();
        };
    }
}
