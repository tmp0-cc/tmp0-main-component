package cc.tmp0.console;

import org.jline.reader.LineReader;
import org.jline.terminal.Attributes;
import org.jline.terminal.Terminal;
import org.jline.terminal.TerminalBuilder;
import org.jline.utils.AttributedString;
import org.jline.utils.InfoCmp.Capability;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * The one way out of the application: every log line, every command result and everything written to
 * {@code System.out} or {@code System.err} ends up here, and from here on the JLine terminal, formatted
 * by {@link ConsoleLineFormatter}.
 *
 * <p>While the admin is typing, new lines are printed <em>above</em> the prompt with
 * {@link LineReader#printAbove} and the prompt is redrawn below them, so the prompt always stays the
 * last line and half-typed input is never overwritten. While a command runs, the same lock keeps log
 * lines from tearing the spinner line.
 *
 * <p>Nothing in here may log: the log appender calls this class, so a log call would recurse.
 */
public final class ConsoleOutput {

    /** What the terminal can show, probed once. */
    public record Capabilities(String type, int colors, boolean unicode, boolean interactive, String charset,
                               ConsoleEnvironment environment) {
    }

    private static final Object SHARED_LOCK = new Object();
    private static volatile ConsoleOutput shared;
    private static boolean systemStreamsInstalled;

    private final Terminal terminal;
    private final Capabilities capabilities;
    private final ConsoleLineFormatter format;
    private final Clock clock;
    private final ReentrantLock lock = new ReentrantLock();
    private final ThreadLocal<Boolean> printing = new ThreadLocal<>();

    private volatile LineReader reader;
    private Transient active;
    private boolean transientShown;
    private boolean cursorHidden;
    private LocalDate shownDay;

    private ConsoleOutput(Terminal terminal, ConsoleEnvironment environment, Clock clock) {
        this.terminal = terminal;
        this.clock = clock;
        this.capabilities = probe(terminal, environment);
        Glyphs glyphs = Glyphs.of(capabilities.unicode(), terminal.outputEncoding());
        this.format = new ConsoleLineFormatter(ConsoleTheme.forColors(capabilities.colors()), glyphs, clock.getZone(),
                capabilities.interactive());
    }

    // --- Creation ---

    /** The console of this process, opened on first use. */
    public static ConsoleOutput shared() {
        ConsoleOutput current = shared;
        if (current == null) {
            synchronized (SHARED_LOCK) {
                current = shared;
                if (current == null) {
                    current = open(ConsoleEnvironment.detect(System::getenv, ConsoleEnvironment.runsInIde()));
                    shared = current;
                }
            }
        }
        return current;
    }

    /** A console on an existing terminal, for tests and for embedding. */
    public static ConsoleOutput of(Terminal terminal, ConsoleEnvironment environment, Clock clock) {
        return new ConsoleOutput(terminal, environment, clock);
    }

    private static ConsoleOutput open(ConsoleEnvironment environment) {
        Terminal terminal;
        try {
            terminal = openSystemTerminal(environment);
        } catch (Throwable failure) {
            terminal = openFallbackTerminal(failure);
        }
        ConsoleOutput output = new ConsoleOutput(terminal, environment, Clock.systemDefaultZone());
        output.restoreTerminalOnExit();
        // Without a terminal there is no width to ask for: as wide as command output is at 80 columns
        ShellFormatter.setWidthSupplier(() -> output.width() == 0 ? 78 : Math.max(40, Math.min(120, output.width() - output.format.indentWidth())));
        return output;
    }

    /**
     * The real terminal. {@code dumb(true)} makes JLine fall back quietly when stdin is no TTY (an IDE run
     * window, a service, {@code nohup}) instead of logging a warning with a stack trace.
     */
    private static Terminal openSystemTerminal(ConsoleEnvironment environment) throws IOException {
        TerminalBuilder builder = TerminalBuilder.builder()
                .name("tmp0")
                .system(true)
                .dumb(true)
                // Only matters without a TTY: an IDE run window shows colour, a log file does not
                .color(!environment.noColor() && (environment.forceColor() || environment.ide()));
        if (environment.terminalType() != null) {
            builder.type(environment.terminalType());
        }
        if (environment.charset() != null) {
            builder.encoding(environment.charset());
        }
        return builder.build();
    }

    private static Terminal openFallbackTerminal(Throwable cause) {
        try {
            return TerminalBuilder.builder().name("tmp0").system(false).type(Terminal.TYPE_DUMB)
                    .streams(System.in, System.out).build();
        } catch (IOException e) {
            e.addSuppressed(cause);
            throw new IllegalStateException("No terminal could be opened for the admin console", e);
        }
    }

    private static Capabilities probe(Terminal terminal, ConsoleEnvironment environment) {
        String type = terminal.getType() == null ? Terminal.TYPE_DUMB : terminal.getType();
        boolean dumb = type.startsWith(Terminal.TYPE_DUMB);
        Integer maxColors = terminal.getNumericCapability(Capability.max_colors);

        int colors;
        if (environment.noColor()) {
            colors = 0;
        } else if (dumb) {
            colors = type.equals(Terminal.TYPE_DUMB_COLOR) ? 16 : 0;
        } else {
            colors = maxColors == null || maxColors < 8 ? 8 : maxColors;
        }

        boolean unicode = !environment.asciiOnly() && terminal.outputEncoding().newEncoder().canEncode('─');
        return new Capabilities(type, colors, unicode, !dumb, terminal.outputEncoding().name(), environment);
    }

    // --- Access ---

    public Terminal terminal() {
        return terminal;
    }

    public Capabilities capabilities() {
        return capabilities;
    }

    public ConsoleLineFormatter format() {
        return format;
    }

    public Clock clock() {
        return clock;
    }

    /** Terminal width in columns, or {@code 0} when there is no terminal to ask. */
    public int width() {
        return capabilities.interactive() ? Math.max(0, terminal.getColumns()) : 0;
    }

    /**
     * True for a pipe, a file or a service: no cursor control and no IDE window. A prompt there can never be
     * redrawn, so it would only litter the log with stale prompts and carriage returns. Input is still read,
     * just without a prompt.
     */
    public boolean promptless() {
        return !capabilities.interactive() && !capabilities.environment().ide();
    }

    /** The line editor currently reading input, so output can go above its prompt. */
    void attach(LineReader lineReader) {
        this.reader = lineReader;
    }

    void detach() {
        this.reader = null;
    }

    /** {@code ANSI} text for this terminal, or plain text when colour is off. */
    public String ansi(AttributedString text) {
        return capabilities.colors() > 0 ? text.toAnsi(terminal) : text.toString();
    }

    // --- Printing ---

    /** Prints command output. */
    public void print(String text) {
        print(clock.instant(), format.content(text), false);
    }

    /** Prints text that came from outside the process; no escape sequence in it reaches the terminal. */
    public void printPlain(String text) {
        print(clock.instant(), format.plain(text), true);
    }

    public void log(Instant at, ConsoleLevel level, String loggerName, String message, String throwable) {
        print(at, format.logContent(level, loggerName, message, throwable), true);
    }

    private void print(Instant at, AttributedString content, boolean stamped) {
        if (Boolean.TRUE.equals(printing.get())) return; // a failure while printing must not print again
        List<AttributedString> lines = format.lines(at, content, width(), stamped);
        if (lines.isEmpty()) return;

        printing.set(Boolean.TRUE);
        lock.lock();
        try {
            LocalDate day = at.atZone(clock.getZone()).toLocalDate();
            if (stamped && capabilities.interactive() && !day.equals(shownDay)) {
                shownDay = day;
                lines = new ArrayList<>(lines);
                lines.addFirst(format.dayLine(day));
            }
            eraseTransient();
            AttributedString block = AttributedString.join(AttributedString.NEWLINE, lines);
            LineReader current = reader;
            if (current != null && current.isReading() && !promptless()) {
                current.printAbove(capabilities.colors() > 0 ? block : new AttributedString(block.toString()));
            } else {
                terminal.writer().println(ansi(block));
                terminal.writer().flush();
            }
            drawTransient();
        } catch (RuntimeException e) {
            // The console is a convenience; a broken terminal must never take the caller down with it
        } finally {
            lock.unlock();
            printing.remove();
        }
    }

    /** Clears the screen; the prompt is drawn again by the line editor. */
    public void clearScreen() {
        lock.lock();
        try {
            if (capabilities.interactive()) {
                terminal.puts(Capability.clear_screen);
                terminal.flush();
            }
        } finally {
            lock.unlock();
        }
    }

    // --- A line that stands in for the prompt while something runs ---

    /**
     * A single line below the output that is redrawn in place, such as a spinner. Log lines printed meanwhile
     * appear above it. Does nothing on a terminal that cannot move the cursor.
     */
    public Transient transientLine(Supplier<AttributedString> line) {
        Transient handle = new Transient(line);
        lock.lock();
        try {
            if (active != null) active.close();
            if (capabilities.interactive()) active = handle;
        } finally {
            lock.unlock();
        }
        return handle;
    }

    public final class Transient implements AutoCloseable {
        private final Supplier<AttributedString> line;

        private Transient(Supplier<AttributedString> line) {
            this.line = line;
        }

        /** Draws the current state of the line, replacing what was drawn before. */
        public void draw() {
            lock.lock();
            try {
                if (active != this) return;
                eraseTransient();
                drawTransient();
            } catch (RuntimeException e) {
                // see print()
            } finally {
                lock.unlock();
            }
        }

        /** Removes the line; later {@link #draw()} calls do nothing. */
        @Override
        public void close() {
            lock.lock();
            try {
                if (active != this) return;
                eraseTransient();
                active = null;
                if (cursorHidden) {
                    terminal.puts(Capability.cursor_normal);
                    terminal.flush();
                    cursorHidden = false;
                }
            } catch (RuntimeException e) {
                // see print()
            } finally {
                lock.unlock();
            }
        }
    }

    private void drawTransient() {
        if (active == null) return;
        AttributedString line = active.line.get();
        int width = width();
        if (width > 8 && line.columnLength() > width - 1) {
            line = line.columnSubSequence(0, width - 1);
        }
        if (!cursorHidden) {
            terminal.puts(Capability.cursor_invisible);
            cursorHidden = true;
        }
        terminal.writer().print('\r');
        terminal.writer().print(ansi(line));
        terminal.writer().flush();
        transientShown = true;
    }

    private void eraseTransient() {
        if (!transientShown) return;
        terminal.writer().print('\r');
        if (!terminal.puts(Capability.clr_eol)) {
            terminal.writer().print("\u001B[K");
        }
        terminal.writer().flush();
        transientShown = false;
    }

    // --- Process-wide hooks ---

    /**
     * Sends everything written to {@code System.out} and {@code System.err} through the console, so the
     * Spring banner, {@code printStackTrace()} and libraries that print directly look like the rest.
     * Call as early as possible in {@code main}.
     */
    public static void installSystemStreams() {
        ConsoleOutput output = shared();
        synchronized (SHARED_LOCK) {
            if (systemStreamsInstalled) return;
            systemStreamsInstalled = true;
        }
        System.setOut(new PrintStream(new LineSink(output, System.out), true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(new LineSink(output, System.err), true, StandardCharsets.UTF_8));
    }

    /**
     * A killed JVM would leave the terminal in raw mode, with no echo and a hidden cursor, in the admin's
     * screen window. Restore it on the way out.
     */
    private void restoreTerminalOnExit() {
        Attributes original = terminal.getAttributes();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                if (capabilities.interactive()) {
                    terminal.setAttributes(original);
                    terminal.puts(Capability.cursor_normal);
                }
                terminal.flush();
            } catch (RuntimeException e) {
                // nothing left to do
            }
        }, "tmp0-console-restore"));
    }

    /** Collects bytes until a line is complete, then hands it to the console. */
    private static final class LineSink extends OutputStream {
        private final ConsoleOutput output;
        private final PrintStream original;
        private final ByteArrayOutputStream pending = new ByteArrayOutputStream();

        LineSink(ConsoleOutput output, PrintStream original) {
            this.output = output;
            this.original = original;
        }

        @Override
        public synchronized void write(int b) {
            if (b == '\n') {
                emit();
            } else {
                pending.write(b);
            }
        }

        @Override
        public synchronized void write(byte[] bytes, int offset, int length) {
            for (int i = offset; i < offset + length; i++) {
                write(bytes[i]);
            }
        }

        private void emit() {
            String line = pending.toString(StandardCharsets.UTF_8);
            pending.reset();
            if (Boolean.TRUE.equals(output.printing.get())) {
                original.println(line); // the console itself wrote to System.out: do not loop
            } else {
                output.print(output.clock.instant(), output.format.content(line), true);
            }
        }
    }
}
