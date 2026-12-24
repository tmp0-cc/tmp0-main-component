package cc.tmp0.console;

import org.jline.keymap.KeyMap;
import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.LineReaderBuilder;
import org.jline.reader.MaskingCallback;
import org.jline.reader.Reference;
import org.jline.reader.UserInterruptException;
import org.jline.reader.impl.history.DefaultHistory;
import org.jline.reader.impl.LineReaderImpl;
import org.jline.terminal.Terminal;
import org.jline.utils.AttributedString;
import org.jline.utils.AttributedStringBuilder;
import org.jline.widget.AutosuggestionWidgets;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntConsumer;
import java.util.function.LongSupplier;

import static cc.tmp0.console.ShellFormatter.*;

/**
 * The interactive part of the console: reads what the admin types and runs it.
 *
 * <p>The prompt is the line prefix with nothing behind it, {@code [date clock] tmp0 > }, and it is always the
 * last line on the screen: output arrives above it through {@link ConsoleOutput}. At the right edge of the
 * prompt line it shows how many files there are. A background ticker keeps the clock moving and the file count
 * current, and draws a spinner in place of the prompt while a command takes longer than a moment.
 *
 * <p>Everything here is plain JLine ({@link LineReader}, {@link Terminal}, history, completion, highlighting
 * and the suggestion widgets), no other console library.
 */
public final class ConsoleSession implements AutoCloseable {

    /**
     * @param historyFile  where commands are remembered between runs
     * @param animations   banner reveal, spinner and the flash on the file count
     * @param tick         how often the clock in the prompt moves
     * @param countRefresh how often the file count is read
     * @param flash        how long an arrow marks a changed file count
     */
    public record Settings(Path historyFile, boolean animations, Duration tick, Duration countRefresh, Duration flash) {

        public static Settings of(Path historyFile, boolean animations) {
            return new Settings(historyFile, animations, Duration.ofSeconds(1), Duration.ofSeconds(5), Duration.ofSeconds(3));
        }
    }

    private static final String REFRESH_WIDGET = "tmp0-refresh-prompt";
    private static final String ACCEPT_WIDGET = "tmp0-accept-line";
    private static final Duration SPINNER_DELAY = Duration.ofMillis(250);
    private static final Duration SPINNER_FRAME = Duration.ofMillis(80);
    private static final long DOUBLE_PRESS_NANOS = Duration.ofMillis(500).toNanos();
    private static final long FORCE_QUIT_NANOS = Duration.ofSeconds(2).toNanos();

    private final ConsoleOutput out;
    private final ConsoleLineFormatter format;
    private final CommandRegistry registry;
    private final LongSupplier fileCount;
    private final Settings settings;
    private final IntConsumer stop;

    private LineReaderImpl reader;
    private DefaultHistory history;
    private Thread thread;
    private ScheduledExecutorService ticker;
    private volatile boolean running;
    private final AtomicBoolean stopping = new AtomicBoolean();

    // The right-hand side of the prompt
    private volatile long files = -1;
    private volatile int trend;
    private volatile long trendUntil;

    // The prompt as last drawn, so an unchanged prompt is not redrawn
    private volatile String shownPrompt;
    private volatile String shownRightPrompt;
    private volatile String nextPrompt = "";
    private volatile String nextRightPrompt;

    private volatile Thread busyThread;
    private volatile long lastInterrupt;
    private long lastEndOfInput;
    private boolean explainedInterrupt;

    /** @param stop ends the process with the given exit status */
    public ConsoleSession(ConsoleOutput out, CommandRegistry registry, LongSupplier fileCount, Settings settings,
                          IntConsumer stop) {
        this.out = out;
        this.format = out.format();
        this.registry = registry;
        this.fileCount = fileCount;
        this.settings = settings;
        this.stop = stop;
    }

    // --- Lifecycle ---

    /** Opens the prompt on its own thread and returns at once. */
    public synchronized void start() {
        if (running) return;
        running = true;

        reader = buildReader();
        out.attach(reader);

        ticker = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread t = new Thread(task, "tmp0-console-ticker");
            t.setDaemon(true);
            return t;
        });
        ticker.execute(this::refreshFileCount);
        ticker.scheduleWithFixedDelay(this::refreshFileCount,
                settings.countRefresh().toMillis(), settings.countRefresh().toMillis(), TimeUnit.MILLISECONDS);
        ticker.scheduleWithFixedDelay(this::tick,
                settings.tick().toMillis(), settings.tick().toMillis(), TimeUnit.MILLISECONDS);

        if (out.capabilities().interactive()) {
            out.terminal().handle(Terminal.Signal.INT, signal -> onInterruptWhileBusy());
        }

        thread = new Thread(this::run, "tmp0-console");
        thread.setDaemon(true);
        thread.start();
    }

    public boolean isRunning() {
        return running;
    }

    /** Blocks until the prompt has closed, for tests. */
    public void await(Duration timeout) throws InterruptedException {
        Thread current = thread;
        if (current != null) current.join(timeout.toMillis());
    }

    @Override
    public void close() {
        Thread current;
        synchronized (this) {
            if (thread == null) return;
            running = false;
            current = thread;
            thread = null;
        }
        if (current != Thread.currentThread()) {
            current.interrupt();
            try {
                current.join(2_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        ticker.shutdownNow();
        out.detach();
        try {
            history.save();
        } catch (IOException | RuntimeException e) {
            // losing the history is not worth a failed shutdown
        }
    }

    private LineReaderImpl buildReader() {
        Path file = settings.historyFile();
        try {
            if (file != null && file.toAbsolutePath().getParent() != null) {
                Files.createDirectories(file.toAbsolutePath().getParent());
            }
        } catch (IOException e) {
            file = null; // a prompt without history is better than no prompt
        }

        history = new DefaultHistory();
        LineReaderBuilder builder = LineReaderBuilder.builder()
                .terminal(out.terminal())
                .appName("tmp0")
                .parser(CommandRegistry.newParser())
                .completer(new ConsoleCompleter(registry))
                .highlighter(new ConsoleHighlighter(registry, format.theme()))
                .history(history)
                .variable(LineReader.HISTORY_SIZE, 500)
                .variable(LineReader.HISTORY_FILE_SIZE, 1_000)
                .variable(LineReader.LIST_MAX, 60)
                .option(LineReader.Option.CASE_INSENSITIVE, true)
                .option(LineReader.Option.COMPLETE_IN_WORD, true)
                .option(LineReader.Option.AUTO_GROUP, true)
                .option(LineReader.Option.GROUP, true)
                .option(LineReader.Option.HISTORY_IGNORE_DUPS, true)
                .option(LineReader.Option.HISTORY_REDUCE_BLANKS, true)
                // '!' is part of reasons and hashes, not a history reference
                .option(LineReader.Option.DISABLE_EVENT_EXPANSION, true);
        if (file != null) builder.variable(LineReader.HISTORY_FILE, file);

        LineReaderImpl created = (LineReaderImpl) builder.build();
        created.getWidgets().put(REFRESH_WIDGET, () -> {
            created.setPrompt(nextPrompt);
            created.setRightPrompt(nextRightPrompt);
            return true;
        });
        // The line the admin sent stays in the transcript as typed; the file count belongs to the live prompt only
        created.getWidgets().put(ACCEPT_WIDGET, () -> {
            created.setRightPrompt("");
            return created.getBuiltinWidgets().get(LineReader.ACCEPT_LINE).apply();
        });
        created.getKeyMaps().get(LineReader.MAIN).bind(new Reference(ACCEPT_WIDGET), KeyMap.ctrl('M'), KeyMap.ctrl('J'));

        if (out.capabilities().interactive()) {
            // Fish-style grey suggestion from the history; the right arrow accepts it
            new AutosuggestionWidgets(created).enable();
        }
        return created;
    }

    // --- The prompt loop ---

    private void run() {
        try {
            if (!out.promptless()) banner();
            while (running) {
                String line;
                shownPrompt = null;
                shownRightPrompt = null;
                try {
                    line = reader.readLine(promptText(), rightPromptText(), (MaskingCallback) null, null);
                } catch (UserInterruptException e) {
                    explainInterrupt();
                    continue;
                } catch (EndOfFileException e) {
                    if (endOfInput()) break;
                    continue;
                }
                if (!execute(line)) break;
            }
        } catch (Throwable failure) {
            if (running) {
                out.log(out.clock().instant(), ConsoleLevel.ERROR, "console",
                        "The console stopped: " + failure, null);
            }
        } finally {
            running = false;
            out.detach();
        }
    }

    /** Runs one line; returns whether the prompt should stay open. */
    private boolean execute(String line) {
        String text = line.strip();
        if (text.isEmpty()) return true;

        long started = System.nanoTime();
        ConsoleOutput.Transient spinner = null;
        ScheduledFuture<?> animation = null;
        if (settings.animations() && out.capabilities().interactive()) {
            int[] frame = {0};
            String label = text.length() > 48 ? text.substring(0, 47) + "…" : text;
            spinner = out.transientLine(() -> format.spinnerLine(out.clock().instant(), frame[0]++, label,
                    Duration.ofNanos(System.nanoTime() - started)));
            animation = ticker.scheduleAtFixedRate(spinner::draw,
                    SPINNER_DELAY.toMillis(), SPINNER_FRAME.toMillis(), TimeUnit.MILLISECONDS);
        }

        busyThread = Thread.currentThread();
        CommandRegistry.Outcome outcome;
        try {
            outcome = registry.execute(text);
        } catch (ExitRequested exit) {
            stopServer(0);
            return false;
        } finally {
            busyThread = null;
            Thread.interrupted(); // an interrupt aimed at the command must not leak into the prompt
            if (animation != null) animation.cancel(false);
            if (spinner != null) spinner.close();
        }

        out.print(outcome.text());
        ticker.execute(this::refreshFileCount); // the command may have added or removed files
        return true;
    }

    private void explainInterrupt() {
        if (explainedInterrupt) return;
        explainedInterrupt = true;
        out.print(dim("Input discarded. Type ") + bold("exit") + dim(" to stop the server."));
    }

    /**
     * Ctrl+D once is easy to hit by accident; twice in a row ends the console. Without a terminal there is
     * no key to press: end of input means stdin is closed, so there is nothing more to wait for.
     */
    private boolean endOfInput() {
        if (!out.capabilities().interactive()) {
            out.print(info("Console input is closed: the server keeps running without a prompt."));
            return true;
        }
        long now = System.nanoTime();
        boolean again = now - lastEndOfInput < DOUBLE_PRESS_NANOS;
        lastEndOfInput = now;
        if (again) {
            out.print(info("Input closed. The server keeps running; press Ctrl+C to stop it."));
            return true;
        }
        out.print(bold("exit") + dim(" stops the server, Ctrl+D again only the prompt."));
        return false;
    }

    /**
     * Shuts the application down in order. On a thread of its own: the shutdown closes this console and waits
     * for its thread, which would never end while it is itself inside {@code System.exit}.
     */
    private void stopServer(int status) {
        if (!stopping.compareAndSet(false, true)) return;
        out.print(info("Stopping the server, this can take 30 seconds."));
        new Thread(() -> stop.accept(status), "tmp0-stop").start();
    }

    /**
     * Ctrl+C outside the prompt. While a command runs: interrupt it; a second press within two seconds stops the
     * server. After the console was closed there is no prompt left to type exit into, so it stops the server at once.
     */
    private void onInterruptWhileBusy() {
        Thread busy = busyThread;
        if (busy == null) {
            if (!running) stopServer(130);
            return;
        }
        long now = System.nanoTime();
        if (now - lastInterrupt < FORCE_QUIT_NANOS) {
            stopServer(130);
            return;
        }
        lastInterrupt = now;
        busy.interrupt();
        out.print(warn("Interrupting the command. Press Ctrl+C again within 2 seconds to stop the server."));
    }

    // --- Prompt text ---

    private String promptText() {
        return out.promptless() ? "" : out.ansi(format.prefix(out.clock().instant()));
    }

    /** {@code files 1,234} for a terminal that can place it, nothing for one that cannot. */
    private String rightPromptText() {
        if (!out.capabilities().interactive()) return null;
        return out.ansi(format.rightPrompt(files, currentTrend()));
    }

    private int currentTrend() {
        return System.currentTimeMillis() < trendUntil ? trend : 0;
    }

    private void refreshFileCount() {
        try {
            long now = fileCount.getAsLong();
            long before = files;
            if (before >= 0 && now != before && settings.animations()) {
                trend = now > before ? 1 : -1;
                trendUntil = System.currentTimeMillis() + settings.flash().toMillis();
            }
            files = now;
        } catch (RuntimeException e) {
            // The database is unreachable: keep showing the last number
        }
    }

    /** Moves the clock and applies the new file count while the admin is looking at the prompt. */
    private void tick() {
        try {
            LineReaderImpl current = reader;
            if (current == null || !out.capabilities().interactive() || !current.isReading()) return;

            String prompt = promptText();
            String right = rightPromptText();
            if (prompt.equals(shownPrompt) && right.equals(shownRightPrompt)) return;
            shownPrompt = prompt;
            shownRightPrompt = right;
            nextPrompt = prompt;
            nextRightPrompt = right;

            current.callWidget(REFRESH_WIDGET);
            current.callWidget(LineReader.REDRAW_LINE);
            current.callWidget(LineReader.REDISPLAY);
        } catch (RuntimeException e) {
            // The prompt was closed under us; the next readLine draws a fresh one
        }
    }

    // --- Banner ---

    private void banner() {
        Glyphs glyphs = format.glyphs();
        int inner = 44;
        String bar = glyphs.boxHorizontal.repeat(inner);
        String title = "tmp0.cc  Admin Console";
        int left = (inner - title.length()) / 2;
        String centered = " ".repeat(left) + title + " ".repeat(inner - title.length() - left);

        reveal(bold(cyan("  " + glyphs.boxTopLeft + bar + glyphs.boxTopRight)));
        reveal(bold(cyan("  " + glyphs.boxVertical + centered + glyphs.boxVertical)));
        reveal(bold(cyan("  " + glyphs.boxBottomLeft + bar + glyphs.boxBottomRight)));
        reveal(dim("  " + terminalSummary()));
        reveal(dim("  Type ") + bold("help") + dim(" for commands " + glyphs.bullet + " ")
                + bold("TAB") + dim(" completes " + glyphs.bullet + " ")
                + bold("Ctrl+R") + dim(" searches the history"));
    }

    private String terminalSummary() {
        ConsoleOutput.Capabilities c = out.capabilities();
        StringBuilder summary = new StringBuilder(c.type());
        summary.append(c.colors() > 256 ? ", truecolor" : c.colors() > 0 ? ", " + c.colors() + " colours" : ", no colour");
        summary.append(c.unicode() ? ", " + c.charset() : ", " + c.charset() + " (ASCII symbols)");
        if (c.environment().multiplexer() != ConsoleEnvironment.Multiplexer.NONE) {
            summary.append(", inside ").append(c.environment().multiplexer().label());
        }
        if (!c.interactive()) summary.append(", no cursor control: no right-hand file count, no animations");
        return summary.toString();
    }

    /** Prints a banner line, typed out from the left when the terminal can redraw a line. */
    private void reveal(String raw) {
        AttributedString content = format.content(raw);
        int width = content.columnLength();
        if (!settings.animations() || !out.capabilities().interactive() || width == 0) {
            out.print(out.clock().instant(), content);
            return;
        }

        int[] shown = {0};
        ConsoleOutput.Transient line = out.transientLine(() -> new AttributedStringBuilder()
                .append(format.prefix(out.clock().instant()))
                .append(content.columnSubSequence(0, Math.min(shown[0], width)))
                .toAttributedString());
        try {
            for (; shown[0] < width && running; shown[0] += 4) {
                line.draw();
                Thread.sleep(8);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            line.close();
        }
        out.print(out.clock().instant(), content);
    }
}
