package cc.tmp0.console;

import org.jline.utils.AttributedString;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.function.IntSupplier;

/**
 * ANSI color and formatting utilities for console command output.
 *
 * <p>The sequences are only a description of the styling: {@link ConsoleOutput} parses them, applies
 * the console's light grey to everything without a colour of its own, and renders the result for the
 * terminal at hand, including terminals that show fewer colours or none.
 */
public final class ShellFormatter {

    private ShellFormatter() {}

    // ANSI color codes
    private static final String RESET = "\033[0m";
    private static final String BOLD = "\033[1m";
    private static final String DIM = "\033[2m";

    private static final String RED = "\033[31m";
    private static final String GREEN = "\033[32m";
    private static final String YELLOW = "\033[33m";
    private static final String BLUE = "\033[34m";
    private static final String MAGENTA = "\033[35m";
    private static final String CYAN = "\033[36m";
    private static final String WHITE = "\033[37m";

    private static final int DEFAULT_WIDTH = 120;
    private static volatile IntSupplier widthSupplier = () -> DEFAULT_WIDTH;

    /** Lets the console narrow the table rules to the room beside the indent. */
    static void setWidthSupplier(IntSupplier supplier) {
        widthSupplier = supplier;
    }

    private static String separator() {
        return "─".repeat(Math.max(20, widthSupplier.getAsInt()));
    }

    // --- Text coloring ---

    public static String bold(String text) {
        return BOLD + text + RESET;
    }

    public static String dim(String text) {
        return DIM + text + RESET;
    }

    public static String red(String text) {
        return RED + text + RESET;
    }

    public static String green(String text) {
        return GREEN + text + RESET;
    }

    public static String yellow(String text) {
        return YELLOW + text + RESET;
    }

    public static String blue(String text) {
        return BLUE + text + RESET;
    }

    public static String cyan(String text) {
        return CYAN + text + RESET;
    }

    public static String white(String text) {
        return WHITE + text + RESET;
    }

    // --- Status badges ---

    public static String success(String text) {
        return GREEN + "✓ " + RESET + text;
    }

    public static String error(String text) {
        return RED + "✗ " + RESET + text;
    }

    public static String warn(String text) {
        return YELLOW + "⚠ " + RESET + text;
    }

    public static String info(String text) {
        return CYAN + "ℹ " + RESET + text;
    }

    // --- Flag badges ---

    public static String badge(String label, String color) {
        return switch (color) {
            case "red" -> red(label);
            case "green" -> green(label);
            case "yellow" -> yellow(label);
            default -> BOLD + "[" + label + "]" + RESET;
        };
    }

    // --- Table helpers ---

    public static String header(String text) {
        return "\n" + BOLD + CYAN + text + RESET + "\n\n";
    }

    public static String subheader(String text) {
        return BOLD + text + RESET + "\n";
    }

    public static String tableHeader(String format, Object... args) {
        return DIM + String.format(format, args) + RESET + "\n"
                + DIM + separator() + RESET + "\n";
    }

    /** Pads to {@code width} columns; unlike {@code %-10s} it does not count colour sequences. */
    public static String left(String text, int width) {
        return text + padding(text, width);
    }

    public static String right(String text, int width) {
        return padding(text, width) + text;
    }

    private static String padding(String text, int width) {
        return " ".repeat(Math.max(0, width - AttributedString.fromAnsi(text).columnLength()));
    }

    /**
     * A table row that fits the console: the fixed cells, then a name shortened to the room that is left,
     * then notes such as flags, which are never shortened.
     */
    public static String tableRow(String cells, String name, String notes) {
        String end = notes.isEmpty() ? "" : " " + notes;
        int room = Math.max(4, widthSupplier.getAsInt() - AttributedString.fromAnsi(cells + end).columnLength());
        AttributedString shown = new AttributedString(name == null ? "" : name);
        String fitted = shown.columnLength() <= room ? shown.toString() : shown.columnSubSequence(0, room - 3) + "...";
        return cells + fitted + end + "\n";
    }

    private static final DateTimeFormatter SHORT_DATE = DateTimeFormatter.ofPattern("MM-dd HH:mm");

    /** {@code 12-25 20:10}: 11 columns, for tables; the info commands show the year. */
    public static String shortDate(LocalDateTime at) {
        return at == null ? "N/A" : at.format(SHORT_DATE);
    }

    /** Time left until {@code at}, in at most 7 columns: {@code 6d}, {@code 23h}, {@code 5m}, {@code expired}. */
    public static String timeLeft(LocalDateTime now, LocalDateTime at) {
        Duration left = Duration.between(now, at);
        if (left.isNegative()) return "expired";
        if (left.toDays() > 0) return left.toDays() + "d";
        if (left.toHours() > 0) return left.toHours() + "h";
        return left.toMinutes() > 0 ? left.toMinutes() + "m" : "<1m";
    }

    public static String tableFooter(String text) {
        return DIM + separator() + RESET + "\n" + DIM + text + RESET + "\n";
    }

    public static String keyValue(String key, Object value) {
        return "  " + DIM + key + RESET + "  " + value + "\n";
    }

    public static String keyValue(String key, Object value, int keyWidth) {
        return "  " + DIM + String.format("%-" + keyWidth + "s", key) + RESET + "  " + value + "\n";
    }

    // --- Progress bar ---

    public static String progressBar(double percent, int width) {
        int filled = (int) (percent / 100 * width);
        filled = Math.max(0, Math.min(filled, width));

        String color;
        if (percent >= 90) color = RED;
        else if (percent >= 70) color = YELLOW;
        else color = GREEN;

        return color + "█".repeat(filled) + DIM + "░".repeat(width - filled) + RESET
                + String.format(" %.1f%%", percent);
    }

    // --- Data formatting ---

    public static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format("%.1f MB", bytes / (1024.0 * 1024));
        return String.format("%.2f GB", bytes / (1024.0 * 1024 * 1024));
    }

    public static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max - 3) + "...";
    }

    public static String colorizeStatus(String status) {
        if (status == null) return dim("N/A");
        return switch (status.toUpperCase()) {
            case "CLEAN", "VALID", "OK", "ACTIVE" -> green(status);
            case "INFECTED", "INVALID", "BLOCKED", "FAILED" -> red(status);
            case "PENDING", "SCANNING", "QUEUED" -> yellow(status);
            case "EXPIRED" -> dim(status);
            default -> status;
        };
    }

    public static String colorizeFlag(String flag) {
        return switch (flag) {
            case "E2EE" -> badge("E2EE", "green");
            case "PW" -> badge("PW", "yellow");
            case "BURN" -> badge("BURN", "yellow");
            case "VIRUS" -> badge("VIRUS", "red");
            case "EXPIRED" -> dim("[EXPIRED]");
            case "EXE" -> badge("EXE", "red");
            case "MIME!" -> badge("MIME!", "yellow");
            default -> "[" + flag + "]";
        };
    }
}
