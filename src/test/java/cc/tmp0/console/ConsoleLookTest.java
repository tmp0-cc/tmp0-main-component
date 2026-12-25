package cc.tmp0.console;

import org.jline.utils.AttributedString;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Colours inside screen and tmux, and the two line layouts: quiet on a terminal, self-contained in a log file. */
class ConsoleLookTest {

    private static final Instant AT = Instant.parse("2026-12-25T19:12:14Z");

    @Test
    void screenAndTmuxAlwaysGet256Colours() {
        for (String term : new String[]{"screen", "screen-bce", "screen.linux", "screen-256color", "tmux", "tmux-256color"}) {
            assertThat(ConsoleEnvironment.resolveType(term, null)).as(term).isEqualTo("screen-256color");
        }
        assertThat(ConsoleEnvironment.resolveType("linux", null)).isNull();
        assertThat(ConsoleEnvironment.resolveType("xterm", null)).isEqualTo("xterm");
    }

    @Test
    void commandColoursFollowTheTheme() {
        String red = ShellFormatter.red("x");
        assertThat(ConsoleTheme.forColors(256).recolour(red)).startsWith("\u001B[38;5;203m");
        assertThat(ConsoleTheme.forColors(8).recolour(red)).isEqualTo(red);
    }

    @Test
    void aTerminalGetsTheClockForLogLinesAndAnIndentForCommands() {
        assertThat(lines(true, "a long message", true, 20)).containsExactly("19:12:14  a long message");
        assertThat(lines(true, "\none\ntwo\n", false, 80)).containsExactly("", "  one", "  two", "");
        assertThat(lines(true, "", false, 80)).isEmpty();
        // Wrapped lines continue under the text
        assertThat(lines(true, "x".repeat(40), true, 40)).containsExactly(
                "19:12:14  " + "x".repeat(30), " ".repeat(10) + "x".repeat(10));
    }

    @Test
    void aLogFileKeepsDateAndNameOnEveryLine() {
        assertThat(lines(false, "one\ntwo", false, 0)).containsExactly(
                "[2026-12-25 19:12:14] tmp0 > one", "[2026-12-25 19:12:14] tmp0 > two");
    }

    private static List<String> lines(boolean compact, String text, boolean stamped, int width) {
        ConsoleLineFormatter format = new ConsoleLineFormatter(ConsoleTheme.forColors(256),
                Glyphs.of(true, StandardCharsets.UTF_8), ZoneOffset.UTC, compact);
        return format.lines(AT, format.content(text), width, stamped).stream().map(AttributedString::toString).toList();
    }
}
