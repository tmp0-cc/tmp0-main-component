package cc.tmp0.console;

import java.nio.charset.Charset;
import java.util.Locale;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * What the process environment says about the terminal, read once and independent of any live terminal.
 *
 * <p>This is where GNU Screen and tmux are handled. JLine ships terminfo data for {@code screen} and
 * {@code screen-256color} but not for {@code tmux}, {@code tmux-256color} or most modern terminals.
 * For those it shells out to {@code infocmp} and, when that is missing (a minimal container, a stripped
 * server), silently falls back to an 8-colour {@code ansi} profile and logs a stack trace.
 * {@link #resolveType} maps such names onto a terminal type JLine knows, so colours and cursor control
 * behave the same no matter what the server has installed.
 *
 * @param multiplexer  the innermost screen or tmux session this process runs in
 * @param term         the raw {@code TERM} value, or {@code null}
 * @param terminalType terminal type to force on JLine, or {@code null} to let JLine decide
 * @param charset      the terminal's character set as the locale names it, or {@code null} when it does not
 * @param noColor      the admin asked for no colour ({@code NO_COLOR})
 * @param forceColor   colour is wanted even though there is no terminal ({@code CLICOLOR_FORCE}, {@code FORCE_COLOR})
 * @param asciiOnly    use plain ASCII instead of box-drawing and symbols ({@code TMP0_CONSOLE_ASCII})
 * @param animations   animations are allowed ({@code TMP0_CONSOLE_ANIMATIONS=0} turns them off)
 * @param ide          started from an IDE run window, which shows colour although it is no terminal
 */
public record ConsoleEnvironment(
        Multiplexer multiplexer,
        String term,
        String terminalType,
        String charset,
        boolean noColor,
        boolean forceColor,
        boolean asciiOnly,
        boolean animations,
        boolean ide) {

    public enum Multiplexer {
        NONE, SCREEN, TMUX;

        public String label() {
            return switch (this) {
                case NONE -> "none";
                case SCREEN -> "GNU Screen";
                case TMUX -> "tmux";
            };
        }
    }

    /** Terminal types JLine carries terminfo data for, so it never has to ask {@code infocmp}. */
    private static final Set<String> BUNDLED = Set.of(
            "ansi", "dumb", "xterm", "xterm-256color", "screen", "screen-256color",
            "rxvt", "rxvt-basic", "rxvt-unicode", "rxvt-unicode-256color",
            "windows", "windows-256color", "windows-conemu", "windows-vtp");

    /** Modern terminals whose TERM names carry no hint of their 256-colour support. */
    private static final Set<String> MODERN = Set.of("alacritty", "foot", "wezterm", "kitty", "ghostty", "contour");

    public static ConsoleEnvironment detect(UnaryOperator<String> env, boolean ide) {
        String term = blankToNull(env.apply("TERM"));
        String colorterm = blankToNull(env.apply("COLORTERM"));
        return new ConsoleEnvironment(
                multiplexer(term, blankToNull(env.apply("TMUX")), blankToNull(env.apply("STY"))),
                term,
                resolveType(term, colorterm),
                localeCharset(env),
                notEmpty(env.apply("NO_COLOR")),
                enabled(env.apply("CLICOLOR_FORCE")) || enabled(env.apply("FORCE_COLOR")),
                enabled(env.apply("TMP0_CONSOLE_ASCII")),
                !disabled(env.apply("TMP0_CONSOLE_ANIMATIONS")),
                ide);
    }

    /** Best effort: IntelliJ puts its runner on the class path and starts the JVM with a launcher port. */
    public static boolean runsInIde() {
        String classPath = System.getProperty("java.class.path", "");
        return System.getProperty("idea.launcher.port") != null
                || classPath.contains("idea_rt.jar")
                || System.getenv("IDEA_INITIAL_DIRECTORY") != null;
    }

    static Multiplexer multiplexer(String term, String tmuxVar, String styVar) {
        // TERM names the innermost layer: screen inside tmux has TERM=screen, tmux inside screen TERM=tmux
        if (term != null) {
            String t = term.toLowerCase(Locale.ROOT);
            if (t.startsWith("tmux")) return Multiplexer.TMUX;
            if (t.startsWith("screen")) return Multiplexer.SCREEN;
        }
        if (tmuxVar != null) return Multiplexer.TMUX;
        if (styVar != null) return Multiplexer.SCREEN;
        return Multiplexer.NONE;
    }

    /**
     * Maps {@code TERM} to a type JLine has terminfo data for.
     *
     * @return the type to force, or {@code null} to leave the choice to JLine
     */
    static String resolveType(String term, String colorterm) {
        if (term == null) return null;
        String t = term.toLowerCase(Locale.ROOT);
        if (t.equals("dumb")) return null;

        boolean truecolor = colorterm != null
                && (colorterm.equalsIgnoreCase("truecolor") || colorterm.equalsIgnoreCase("24bit"));
        boolean wide = t.contains("256") || t.contains("direct") || truecolor;

        if (t.startsWith("tmux")) {
            // tmux-256color is nearly identical to screen-256color where it matters: colours and cursor control
            return wide || t.equals("tmux-256color") ? "screen-256color" : "screen";
        }
        if (t.startsWith("screen")) {
            // screen.xterm-256color, screen-bce, screen.linux and friends
            return t.contains("256") ? "screen-256color" : "screen";
        }
        if (BUNDLED.contains(t)) return t;
        if (t.startsWith("xterm")) {
            return wide || t.contains("kitty") || t.contains("ghostty") ? "xterm-256color" : "xterm";
        }
        if (t.startsWith("rxvt")) return t.contains("256") ? "rxvt-unicode-256color" : "rxvt";
        if (MODERN.contains(t) || t.contains("256color") || truecolor) return "xterm-256color";
        return null;
    }

    /**
     * The character set the terminal expects, from {@code LC_ALL}, {@code LC_CTYPE} or {@code LANG}.
     *
     * <p>The JVM cannot be asked: since Java 18 its default character set is UTF-8 whatever the locale says.
     * A GNU Screen window on a server with {@code LANG=C} (or one started without {@code -U}) speaks ASCII, and
     * UTF-8 bytes written into it come out as a row of question marks. Naming the locale's character set lets
     * JLine encode correctly and lets the console fall back to plain ASCII symbols.
     *
     * @return a Java charset name, or {@code null} when no locale is set (Windows, a stripped environment) and
     *         the JVM's own idea has to do
     */
    static String localeCharset(UnaryOperator<String> env) {
        String locale = null;
        for (String name : new String[]{"LC_ALL", "LC_CTYPE", "LANG"}) {
            String value = blankToNull(env.apply(name));
            if (value != null) {
                locale = value; // the first one that is set wins, as in the C library
                break;
            }
        }
        if (locale == null) return null;

        int dot = locale.indexOf('.');
        if (dot < 0) {
            return locale.equals("C") || locale.equals("POSIX") ? "US-ASCII" : null;
        }
        String name = locale.substring(dot + 1);
        int modifier = name.indexOf('@');
        if (modifier >= 0) name = name.substring(0, modifier);
        if (name.equalsIgnoreCase("utf8")) name = "UTF-8";
        try {
            return Charset.isSupported(name) ? Charset.forName(name).name() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static boolean notEmpty(String value) {
        return value != null && !value.isEmpty();
    }

    private static boolean enabled(String value) {
        if (value == null || value.isBlank()) return false;
        String v = value.trim().toLowerCase(Locale.ROOT);
        return !(v.equals("0") || v.equals("false") || v.equals("no") || v.equals("off"));
    }

    private static boolean disabled(String value) {
        if (value == null || value.isBlank()) return false;
        String v = value.trim().toLowerCase(Locale.ROOT);
        return v.equals("0") || v.equals("false") || v.equals("no") || v.equals("off");
    }
}
