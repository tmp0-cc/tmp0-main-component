package cc.tmp0.console;

import org.jline.utils.AttributedStyle;

import java.util.regex.Pattern;

/**
 * The colours of the console, picked for what the terminal can show.
 *
 * <p>The three greys of the line prefix have to stay apart on every terminal:
 * <ul>
 *   <li>256 colours: fixed shades from the xterm cube, independent of the user's palette. GNU Screen reduces
 *       them for a 16-colour terminal; these were picked so that yellow stays yellow there (221 turns red)
 *       and text stays darker than white (250 does not)</li>
 *   <li>16 colours: bright black, bright white, white</li>
 *   <li>8 colours: JLine would collapse dark grey and white into the same colour,
 *       so dark grey becomes faint white and white becomes bold white</li>
 *   <li>none ({@code NO_COLOR}, no terminal): no styling at all</li>
 * </ul>
 */
public final class ConsoleTheme {

    /** {@code [ ]} and {@code >}: dark grey. */
    public final AttributedStyle bracket;
    /** Date and clock: white. */
    public final AttributedStyle stamp;
    /** The word {@code tmp0}: cyan. */
    public final AttributedStyle brand;
    /** Everything that carries no colour of its own: light grey. */
    public final AttributedStyle text;
    /** Secondary text such as logger names and stack traces. */
    public final AttributedStyle muted;
    public final AttributedStyle ok;
    public final AttributedStyle warn;
    public final AttributedStyle error;
    public final AttributedStyle info;
    public final AttributedStyle debug;
    public final AttributedStyle trace;
    public final AttributedStyle accent;
    /** Palette index applied to unstyled characters, or -1 when colour is off. */
    public final int textColor;
    public final boolean colored;

    /** Red, green, yellow, blue, magenta, cyan (ANSI 1 to 6) as lighter shades that stay readable on black. */
    private static final int[] WIDE = {203, 114, 227, 75, 176, 80};
    private static final int WIDE_TEXT = 249;
    private static final Pattern BASIC_COLOUR = Pattern.compile("\\u001B\\[3([1-6])m");

    /** Gives the basic colours of {@link ShellFormatter} the same shades as the rest of the theme. */
    String recolour(String ansi) {
        return textColor != WIDE_TEXT ? ansi : BASIC_COLOUR.matcher(ansi)
                .replaceAll(m -> "\u001B[38;5;" + WIDE[m.group(1).charAt(0) - '1'] + "m");
    }

    private ConsoleTheme(int colors) {
        AttributedStyle d = AttributedStyle.DEFAULT;
        if (colors <= 0) {
            colored = false;
            textColor = -1;
            bracket = stamp = brand = text = muted = ok = warn = error = info = debug = trace = accent = d;
        } else if (colors < 16) {
            colored = true;
            textColor = AttributedStyle.WHITE;
            bracket = d.faint().foreground(AttributedStyle.WHITE);
            stamp = d.bold().foreground(AttributedStyle.WHITE);
            text = d.foreground(AttributedStyle.WHITE);
            muted = bracket;
            brand = d.foreground(AttributedStyle.CYAN);
            ok = d.foreground(AttributedStyle.GREEN);
            warn = d.foreground(AttributedStyle.YELLOW);
            error = d.bold().foreground(AttributedStyle.RED);
            info = brand;
            debug = d.foreground(AttributedStyle.BLUE);
            trace = d.foreground(AttributedStyle.MAGENTA);
            accent = d.bold().foreground(AttributedStyle.CYAN);
        } else {
            colored = true;
            boolean wide = colors >= 256;
            textColor = wide ? WIDE_TEXT : AttributedStyle.WHITE;
            bracket = d.foreground(wide ? 240 : AttributedStyle.BRIGHT);
            stamp = d.foreground(wide ? 231 : AttributedStyle.BRIGHT + AttributedStyle.WHITE);
            text = d.foreground(textColor);
            muted = d.foreground(wide ? 244 : AttributedStyle.BRIGHT);
            brand = d.foreground(wide ? WIDE[5] : AttributedStyle.CYAN);
            ok = d.foreground(wide ? WIDE[1] : AttributedStyle.GREEN);
            warn = d.foreground(wide ? WIDE[2] : AttributedStyle.YELLOW);
            error = d.bold().foreground(wide ? WIDE[0] : AttributedStyle.RED);
            info = brand;
            debug = d.foreground(wide ? WIDE[3] : AttributedStyle.BLUE);
            trace = d.foreground(wide ? WIDE[4] : AttributedStyle.MAGENTA);
            accent = d.bold().foreground(wide ? WIDE[5] : AttributedStyle.CYAN);
        }
    }

    public static ConsoleTheme forColors(int colors) {
        return new ConsoleTheme(colors);
    }
}
