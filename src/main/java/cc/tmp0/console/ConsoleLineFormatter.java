package cc.tmp0.console;

import org.jline.utils.AttributedString;
import org.jline.utils.AttributedStringBuilder;

import java.text.NumberFormat;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Builds every line the console shows.
 *
 * <p>On a terminal ({@code compact}) the layout is quiet: log lines start with the clock alone, command output
 * is only indented, and the prompt is a single {@code ❯}. Without one (a log file, a pipe, an IDE window) every
 * line is {@code [date clock] tmp0 > line}, so that it can be read and searched on its own.
 *
 * <p>Pure functions of their input: no terminal, no clock, which makes the format testable.
 */
public final class ConsoleLineFormatter {

    public static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT);

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);
    private static final DateTimeFormatter MINUTE = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT);

    private static final AttributedString INDENT = new AttributedString("  ");

    /** Below this much room for text, long lines are left to the terminal to wrap. */
    private static final int MIN_WRAP_WIDTH = 24;

    private final ConsoleTheme theme;
    private final Glyphs glyphs;
    private final ZoneId zone;
    private final boolean compact;

    ConsoleLineFormatter(ConsoleTheme theme, Glyphs glyphs, ZoneId zone, boolean compact) {
        this.theme = theme;
        this.glyphs = glyphs;
        this.zone = zone;
        this.compact = compact;
    }

    public ConsoleTheme theme() {
        return theme;
    }

    // --- The prefix ---

    /** What the admin types behind. */
    public AttributedString prompt(Instant at) {
        return compact ? new AttributedString(glyphs.prompt + " ", theme.accent) : prefix(at, true);
    }

    /** The line between the log lines of two days, since those show only the clock. */
    AttributedString dayLine(LocalDate day) {
        return new AttributedString("  " + glyphs.fit("── " + day + " ──"), theme.bracket);
    }

    /** Columns in front of command output. */
    int indentWidth() {
        return prefix(Instant.EPOCH, false).columnLength();
    }

    /** @param stamped whether the line says when it was written, as log lines do and command output does not */
    private AttributedString prefix(Instant at, boolean stamped) {
        if (compact) {
            return stamped ? new AttributedString(TIME.format(at.atZone(zone)) + "  ", theme.muted) : INDENT;
        }
        return new AttributedStringBuilder()
                .styled(theme.bracket, "[")
                .styled(theme.stamp, STAMP.format(at.atZone(zone)))
                .styled(theme.bracket, "]")
                .append(' ')
                .styled(theme.brand, "tmp0")
                .append(' ')
                .styled(theme.bracket, ">")
                .append(' ')
                .toAttributedString();
    }

    // --- Content ---

    /** Command output: may carry colour sequences from {@link ShellFormatter}. */
    public AttributedString content(String raw) {
        return ConsoleText.parse(glyphs.fit(theme.recolour(ConsoleText.keepColours(raw))), theme.textColor);
    }

    /** Text from outside the process, shown without any escape sequence. */
    public AttributedString plain(String raw) {
        return ConsoleText.parse(glyphs.fit(ConsoleText.plain(raw)), theme.textColor);
    }

    /**
     * Puts the prefix in front of every line of {@code content}. Lines wider than the terminal wrap and
     * continue under the text, not under the prefix. Blank lines at the start and end are dropped;
     * on a terminal, command output gets one of each to set it apart.
     *
     * @param width terminal width, or {@code 0} when unknown
     */
    public List<AttributedString> lines(Instant at, AttributedString content, int width, boolean stamped) {
        List<AttributedString> raw = split(content);
        int from = 0;
        int to = raw.size();
        while (from < to && raw.get(from).toString().isBlank()) from++;
        while (to > from && raw.get(to - 1).toString().isBlank()) to--;

        AttributedString prefix = prefix(at, stamped);
        AttributedString indent = new AttributedString(" ".repeat(prefix.columnLength()));
        int room = width - prefix.columnLength();
        boolean spaced = compact && !stamped && from < to;

        List<AttributedString> out = new ArrayList<>(to - from + 2);
        if (spaced) out.add(AttributedString.EMPTY);
        for (int i = from; i < to; i++) {
            AttributedString line = raw.get(i);
            List<AttributedString> pieces = room >= MIN_WRAP_WIDTH && line.columnLength() > room
                    ? line.columnSplitLength(room)
                    : List.of(line);
            for (int p = 0; p < pieces.size(); p++) {
                out.add(AttributedString.join(AttributedString.EMPTY, p == 0 ? prefix : indent, pieces.get(p)));
            }
        }
        if (spaced) out.add(AttributedString.EMPTY);
        return out;
    }

    private static List<AttributedString> split(AttributedString text) {
        List<AttributedString> lines = new ArrayList<>();
        String plain = text.toString();
        int start = 0;
        for (int i = plain.indexOf('\n'); i >= 0; i = plain.indexOf('\n', start)) {
            lines.add(text.subSequence(start, i));
            start = i + 1;
        }
        lines.add(text.subSequence(start, text.length()));
        return lines;
    }

    // --- Log lines ---

    /**
     * {@code INFO  c.t.service.FileService: message}, followed by the stack trace when there is one.
     * Both message and trace are untrusted text and lose every escape sequence.
     *
     * @param loggerName already shortened to a readable length
     * @param throwable  formatted stack trace, or {@code null}
     */
    public AttributedString logContent(ConsoleLevel level, String loggerName, String message, String throwable) {
        AttributedStringBuilder b = new AttributedStringBuilder();
        b.styled(levelStyle(level), level.label());
        b.append(' ');
        b.styled(theme.muted, glyphs.fit(ConsoleText.plain(loggerName)) + ":");
        b.append(' ');
        b.append(plain(message));
        if (throwable != null && !throwable.isBlank()) {
            String[] trace = ConsoleText.plain(throwable).stripTrailing().split("\n", -1);
            for (int i = 0; i < trace.length; i++) {
                b.append('\n');
                b.styled(i == 0 || trace[i].startsWith("Caused by") ? theme.error : theme.muted,
                        glyphs.fit(trace[i].replace("\t", "    ")));
            }
        }
        return b.toAttributedString();
    }

    private org.jline.utils.AttributedStyle levelStyle(ConsoleLevel level) {
        return switch (level) {
            case ERROR -> theme.error;
            case WARN -> theme.warn;
            case INFO -> theme.muted;
            case DEBUG -> theme.debug;
            case TRACE -> theme.trace;
        };
    }

    // --- Right prompt and transient lines ---

    /**
     * {@code 1,234 files · 19:12} at the right edge of the prompt. While the number is changing it is flagged
     * with an arrow: green up for new files, yellow down for deleted ones.
     *
     * @param count total number of files, or a negative number while it is still unknown
     * @param trend {@code > 0} files were added, {@code < 0} removed, {@code 0} unchanged
     */
    public AttributedString rightPrompt(Instant at, long count, int trend) {
        AttributedStringBuilder b = new AttributedStringBuilder();
        if (trend != 0) {
            b.styled(trend > 0 ? theme.ok : theme.warn, (trend > 0 ? glyphs.up : glyphs.down) + " ");
        }
        b.styled(count < 0 ? theme.muted : theme.text,
                count < 0 ? glyphs.ellipsis : NumberFormat.getIntegerInstance(Locale.ROOT).format(count));
        b.styled(theme.muted, " files " + glyphs.bullet + " " + MINUTE.format(at.atZone(zone)) + " ");
        return b.toAttributedString();
    }

    /** The line that stands in for the prompt while a command runs: {@code ⠋ files list 1.2s}. */
    public AttributedString spinnerLine(Instant at, int frame, String label, Duration elapsed) {
        String time = String.format(Locale.ROOT, "%.1fs", elapsed.toMillis() / 1000.0);
        return new AttributedStringBuilder()
                .append(prefix(at, false))
                .styled(theme.accent, glyphs.spinner[Math.floorMod(frame, glyphs.spinner.length)])
                .append(' ')
                .styled(theme.text, glyphs.fit(ConsoleText.plain(label)))
                .append(' ')
                .styled(theme.muted, time)
                .toAttributedString();
    }

    Glyphs glyphs() {
        return glyphs;
    }
}
