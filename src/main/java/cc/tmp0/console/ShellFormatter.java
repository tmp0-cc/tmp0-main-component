package cc.tmp0.console;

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

    private static final String BG_RED = "\033[41m";
    private static final String BG_GREEN = "\033[42m";
    private static final String BG_YELLOW = "\033[43m";

    private static final int DEFAULT_WIDTH = 120;
    private static volatile IntSupplier widthSupplier = () -> DEFAULT_WIDTH;

    /** Lets the console narrow the table rules to the room left of the line prefix. */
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
        return BOLD + GREEN + "✓ " + text + RESET;
    }

    public static String error(String text) {
        return BOLD + RED + "✗ " + text + RESET;
    }

    public static String warn(String text) {
        return BOLD + YELLOW + "⚠ " + text + RESET;
    }

    public static String info(String text) {
        return BOLD + CYAN + "ℹ " + text + RESET;
    }

    // --- Flag badges ---

    public static String badge(String label, String color) {
        return switch (color) {
            case "red" -> BG_RED + BOLD + WHITE + " " + label + " " + RESET;
            case "green" -> BG_GREEN + BOLD + WHITE + " " + label + " " + RESET;
            case "yellow" -> BG_YELLOW + BOLD + WHITE + " " + label + " " + RESET;
            default -> BOLD + "[" + label + "]" + RESET;
        };
    }

    // --- Table helpers ---

    public static String header(String text) {
        return "\n" + BOLD + CYAN + "═══ " + text + " " + "═".repeat(ruleLength(text)) + RESET + "\n";
    }

    public static String subheader(String text) {
        return BOLD + YELLOW + "─── " + text + " " + "─".repeat(ruleLength(text)) + RESET + "\n";
    }

    /**
     * How much rule follows a heading: enough to make the line 55 columns, or less where the
     * terminal is narrower. At 80 columns the line prefix leaves 51, and a heading of 55 was
     * wrapped onto a second line, every time, in the very size production runs at.
     */
    private static int ruleLength(String text) {
        int lead = 5; // "═══ " and the space after the text
        int line = Math.min(55, widthSupplier.getAsInt() - 1);
        return Math.max(1, line - lead - text.length());
    }

    public static String tableHeader(String format, Object... args) {
        return BOLD + WHITE + String.format(format, args) + RESET + "\n"
                + DIM + separator() + RESET + "\n";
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
