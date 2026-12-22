package cc.tmp0.console;

import cc.tmp0.console.CommandRegistry.Param;
import cc.tmp0.console.CommandRegistry.Spec;
import org.jline.reader.Highlighter;
import org.jline.reader.LineReader;
import org.jline.utils.AttributedString;
import org.jline.utils.AttributedStringBuilder;
import org.jline.utils.AttributedStyle;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Colours the line while the admin types it, so a typo shows before Enter:
 * known commands green, a word no command starts with red, {@code --options} cyan,
 * quoted text yellow and numbers magenta.
 */
public final class ConsoleHighlighter implements Highlighter {

    private static final Pattern NUMBER = Pattern.compile("-?\\d+([.,]\\d+)?");

    private record Token(int start, int end, String text, boolean quoted) {
    }

    private final CommandRegistry registry;
    private final ConsoleTheme theme;

    public ConsoleHighlighter(CommandRegistry registry, ConsoleTheme theme) {
        this.registry = registry;
        this.theme = theme;
    }

    @Override
    public AttributedString highlight(LineReader reader, String buffer) {
        if (!theme.colored) return new AttributedString(buffer);

        List<Token> tokens = tokenize(buffer);
        List<String> words = tokens.stream().map(Token::text).toList();
        boolean typingLastWord = !buffer.isEmpty() && !Character.isWhitespace(buffer.charAt(buffer.length() - 1));

        AttributedStringBuilder out = new AttributedStringBuilder(buffer.length());
        int cursor = 0;
        Spec spec = registry.find(words);
        int commandWords = spec != null ? spec.path().size() : knownPrefix(words, typingLastWord);
        Param expectingValue = null;

        for (int i = 0; i < tokens.size(); i++) {
            Token token = tokens.get(i);
            out.append(buffer.substring(cursor, token.start()));
            cursor = token.end();

            AttributedStyle style;
            if (i < commandWords) {
                style = theme.ok.bold();
            } else if (spec == null) {
                style = theme.error;
            } else if (expectingValue != null) {
                style = valueStyle(token);
                expectingValue = null;
            } else if (token.text().startsWith("-") && !NUMBER.matcher(token.text()).matches()) {
                Param option = option(spec, token.text());
                style = option != null ? theme.accent : theme.error.underline();
                if (option != null && !option.flag() && !token.text().contains("=")) expectingValue = option;
            } else {
                style = valueStyle(token);
            }
            out.styled(style, buffer.substring(token.start(), token.end()));
        }
        out.append(buffer.substring(cursor));
        return out.toAttributedString();
    }

    private AttributedStyle valueStyle(Token token) {
        if (token.quoted()) return theme.warn;
        if (NUMBER.matcher(token.text()).matches()) return theme.trace;
        return theme.text;
    }

    private static Param option(Spec spec, String text) {
        if (text.startsWith("--")) {
            int eq = text.indexOf('=');
            String name = text.substring(2, eq >= 0 ? eq : text.length());
            return spec.params().stream().filter(p -> p.name().equals(name)).findFirst().orElse(null);
        }
        return text.length() >= 2
                ? spec.params().stream().filter(p -> p.shortName() == text.charAt(1)).findFirst().orElse(null)
                : null;
    }

    /** How many leading words are the start of some command: all but the last must match exactly. */
    private int knownPrefix(List<String> words, boolean typingLastWord) {
        int known = 0;
        for (int i = 0; i < words.size(); i++) {
            boolean partial = typingLastWord && i == words.size() - 1;
            int index = i;
            boolean exists = registry.commands().stream().anyMatch(spec -> startsLike(spec, words, index, partial));
            if (!exists) break;
            known++;
        }
        return known;
    }

    private static boolean startsLike(Spec spec, List<String> words, int index, boolean partial) {
        if (spec.path().size() <= index) return false;
        for (int j = 0; j < index; j++) {
            if (!spec.path().get(j).equalsIgnoreCase(words.get(j))) return false;
        }
        String candidate = spec.path().get(index).toLowerCase(Locale.ROOT);
        String typed = words.get(index).toLowerCase(Locale.ROOT);
        return partial ? candidate.startsWith(typed) : candidate.equals(typed);
    }

    /** Splits on whitespace outside quotes and remembers where each word sits in the buffer. */
    private static List<Token> tokenize(String buffer) {
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        while (i < buffer.length()) {
            if (Character.isWhitespace(buffer.charAt(i))) {
                i++;
                continue;
            }
            int start = i;
            StringBuilder text = new StringBuilder();
            boolean quoted = false;
            char quote = 0;
            while (i < buffer.length()) {
                char c = buffer.charAt(i);
                if (quote != 0) {
                    if (c == quote) quote = 0; else text.append(c);
                } else if (c == '"' || c == '\'') {
                    quote = c;
                    quoted = true;
                } else if (Character.isWhitespace(c)) {
                    break;
                } else {
                    text.append(c);
                }
                i++;
            }
            tokens.add(new Token(start, i, text.toString(), quoted));
        }
        return tokens;
    }
}
