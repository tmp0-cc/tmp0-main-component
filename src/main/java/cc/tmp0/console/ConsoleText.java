package cc.tmp0.console;

import org.jline.utils.AttributedString;
import org.jline.utils.AttributedStringBuilder;
import org.jline.utils.AttributedStyle;

import java.util.regex.Pattern;

/**
 * Turns text into something that is safe and correctly coloured to put on the admin's terminal.
 *
 * <p>Text reaching the console includes data an uploader controls: file names in {@code files list},
 * paths and messages in log lines. An escape sequence in a file name must not be able to move the
 * cursor, rewrite earlier output, set the window title or fake a prompt. So everything except plain
 * text, line feeds, tabs and colour sequences ({@code ESC [ ... m}) is replaced by {@code ?} before it
 * is parsed, and for log lines even the colour sequences go.
 */
final class ConsoleText {

    private static final String CONTROLS =
            "\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001A\\u001C-\\u001F\\u007F-\\u009F"
                    + "\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069";

    /** Every control character and every escape that is not a colour sequence. */
    private static final Pattern KEEP_COLOURS = Pattern.compile("\\u001B(?!\\[[0-9;]*m)|[" + CONTROLS + "]");

    /** Every control character including all escapes. */
    private static final Pattern PLAIN = Pattern.compile("\\u001B|[" + CONTROLS + "]");

    private static final int TAB_WIDTH = 4;

    private ConsoleText() {}

    /** Text that may carry colour sequences from {@link ShellFormatter}; the rest is neutralised. */
    static String keepColours(String raw) {
        return KEEP_COLOURS.matcher(lineEndings(raw)).replaceAll("?");
    }

    /** Text from outside the process: no escape of any kind survives. */
    static String plain(String raw) {
        return PLAIN.matcher(lineEndings(raw)).replaceAll("?");
    }

    private static String lineEndings(String raw) {
        if (raw == null) return "";
        return raw.indexOf('\r') < 0 ? raw : raw.replace("\r\n", "\n").replace("\r", "");
    }

    /**
     * Parses colour sequences and gives every character without a colour of its own the theme's text colour.
     *
     * <p>JLine's parser resets to "no colour" after each {@code ESC[0m}, so a line like
     * {@code "Files: " + bold("12") + " total"} would lose its light grey after the bold part. That is
     * why the base colour is applied afterwards instead of being set as the builder's style.
     *
     * @param textColor palette index for unstyled characters, or {@code -1} to drop all colour
     */
    static AttributedString parse(String sanitized, int textColor) {
        AttributedString parsed = AttributedString.fromAnsi(sanitized, TAB_WIDTH);
        if (textColor < 0) return new AttributedString(parsed.toString());

        AttributedStringBuilder out = new AttributedStringBuilder(parsed.length() + 16);
        int i = 0;
        while (i < parsed.length()) {
            int end = parsed.runLimit(i);
            AttributedStyle style = parsed.styleAt(i);
            if (!hasForeground(style)) style = style.foreground(textColor);
            out.append(parsed.subSequence(i, end).toString(), style);
            i = end;
        }
        return out.toAttributedString();
    }

    private static boolean hasForeground(AttributedStyle style) {
        // foregroundDefault() un-sets the foreground, so the mask changes only if one had been set
        // (foregroundOff() would be wrong: it marks the foreground as explicitly off, and sets the mask)
        return style.getMask() != style.foregroundDefault().getMask();
    }
}
