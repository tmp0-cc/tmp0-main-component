package cc.tmp0.console;

import java.nio.charset.Charset;
import java.nio.charset.CharsetEncoder;
import java.util.Map;

/**
 * The symbols the console draws with, and a fallback for terminals that cannot show them.
 *
 * <p>A screen session started without {@code -U} on a server with {@code LANG=C} has an ASCII or
 * Latin-1 terminal, where {@code ✓} or {@code ═} come out as garbage. Every character printed through
 * {@link ConsoleOutput} passes {@link #fit}, so the commands can keep using the nicer symbols.
 */
final class Glyphs {

    private static final Map<Character, String> ASCII = Map.ofEntries(
            Map.entry('✓', "+"), Map.entry('✗', "x"), Map.entry('⚠', "!"), Map.entry('ℹ', "i"),
            Map.entry('█', "#"), Map.entry('░', "."), Map.entry('▓', "#"), Map.entry('▒', ":"),
            Map.entry('─', "-"), Map.entry('━', "-"), Map.entry('═', "="), Map.entry('│', "|"),
            Map.entry('║', "|"), Map.entry('╔', "+"), Map.entry('╗', "+"), Map.entry('╚', "+"),
            Map.entry('╝', "+"), Map.entry('┌', "+"), Map.entry('┐', "+"), Map.entry('└', "+"),
            Map.entry('┘', "+"), Map.entry('╭', "+"), Map.entry('╮', "+"), Map.entry('╰', "+"),
            Map.entry('╯', "+"), Map.entry('❯', ">"), Map.entry('…', "..."), Map.entry('→', ">"), Map.entry('←', "<"),
            Map.entry('▲', "^"), Map.entry('▼', "v"), Map.entry('·', "-"), Map.entry('•', "*"),
            Map.entry('—', "-"), Map.entry('–', "-"), Map.entry('‘', "'"), Map.entry('’', "'"),
            Map.entry('“', "\""), Map.entry('”', "\""));

    private final boolean unicode;
    private final CharsetEncoder encoder;

    final String[] spinner;
    final String up;
    final String down;
    final String check;
    final String cross;
    final String boxTopLeft;
    final String boxTopRight;
    final String boxBottomLeft;
    final String boxBottomRight;
    final String boxHorizontal;
    final String boxVertical;
    final String ellipsis;
    final String bullet;
    final String prompt;

    private Glyphs(boolean unicode, Charset charset) {
        this.unicode = unicode;
        this.encoder = charset.newEncoder();
        if (unicode) {
            spinner = new String[]{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"};
            up = "▲";
            down = "▼";
            check = "✓";
            cross = "✗";
            boxTopLeft = "╭";
            boxTopRight = "╮";
            boxBottomLeft = "╰";
            boxBottomRight = "╯";
            boxHorizontal = "─";
            boxVertical = "│";
            ellipsis = "…";
            bullet = "·";
            prompt = "❯";
        } else {
            spinner = new String[]{"|", "/", "-", "\\"};
            up = "+";
            down = "-";
            check = "+";
            cross = "x";
            boxTopLeft = "+";
            boxTopRight = "+";
            boxBottomLeft = "+";
            boxBottomRight = "+";
            boxHorizontal = "-";
            boxVertical = "|";
            ellipsis = "...";
            bullet = "-";
            prompt = ">";
        }
    }

    /** Symbols for a terminal that can show Unicode (when {@code unicode}) or only {@code charset}. */
    static Glyphs of(boolean unicode, Charset charset) {
        return new Glyphs(unicode, charset);
    }

    boolean unicode() {
        return unicode;
    }

    /** Replaces what the terminal cannot show with the closest plain text, anything else with {@code ?}. */
    String fit(String text) {
        if (unicode) return text;
        StringBuilder out = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x7F || (c >= 0xA0 && canEncode(c))) {
                if (out != null) out.append(c);
                continue;
            }
            if (out == null) out = new StringBuilder(text.length() + 8).append(text, 0, i);
            String replacement = ASCII.get(c);
            out.append(replacement != null ? replacement : "?");
        }
        return out == null ? text : out.toString();
    }

    private boolean canEncode(char c) {
        // CharsetEncoder keeps state, and log lines arrive from many threads at once
        synchronized (encoder) {
            return !Character.isSurrogate(c) && encoder.canEncode(c);
        }
    }
}
