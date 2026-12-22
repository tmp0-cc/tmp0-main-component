package cc.tmp0.console;

import cc.tmp0.console.CommandRegistry.Param;
import cc.tmp0.console.CommandRegistry.Spec;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static cc.tmp0.console.ShellFormatter.*;

/** The commands of the console itself: help, clear, exit and a look at what the terminal can do. */
@Component
public class BuiltinCommands {

    private static final String GROUP = "Console";

    private final CommandRegistry registry;

    public BuiltinCommands(CommandRegistry registry) {
        this.registry = registry;
    }

    @Command(name = "help", group = GROUP, description = "List all commands, or describe one")
    public String help(@Option(longName = "command", description = "Command to describe, for example: files list") String[] command) {
        if (command == null || command.length == 0) return overview();

        List<String> words = Arrays.asList(command);
        Spec spec = registry.find(words);
        if (spec != null) return describe(spec);

        List<Spec> family = registry.continuing(words);
        if (family.isEmpty()) return error("No such command: " + String.join(" ", words));

        StringBuilder out = new StringBuilder(header(String.join(" ", words)));
        for (Spec member : family) {
            out.append("  ").append(cyan(member.name())).append("  ").append(dim(member.description())).append("\n");
        }
        return out.toString();
    }

    @Command(name = "clear", group = GROUP, description = "Clear the screen")
    public String clear() {
        ConsoleOutput.shared().clearScreen();
        return "";
    }

    @Command(name = "exit", group = GROUP, description = "Close the console; the server keeps running")
    public String exit() {
        throw new ExitRequested();
    }

    @Command(name = "quit", group = GROUP, description = "Same as exit")
    public String quit() {
        throw new ExitRequested();
    }

    @Command(name = {"console", "info"}, group = GROUP, description = "Show what this terminal supports")
    public String consoleInfo() {
        ConsoleOutput output = ConsoleOutput.shared();
        ConsoleOutput.Capabilities c = output.capabilities();
        ConsoleEnvironment env = c.environment();

        StringBuilder out = new StringBuilder(header("Console"));
        out.append(keyValue("Terminal:", c.type() + dim("  (TERM=" + env.term() + ")"), 14));
        out.append(keyValue("Interactive:", c.interactive() ? green("yes") : yellow("no, plain lines only"), 14));
        out.append(keyValue("Colours:", c.colors() > 256 ? "truecolor" : c.colors() > 0 ? String.valueOf(c.colors()) : yellow("off"), 14));
        out.append(keyValue("Characters:", c.unicode() ? "Unicode (" + c.charset() + ")" : yellow(c.charset() + ", ASCII symbols"), 14));
        out.append(keyValue("Multiplexer:", env.multiplexer().label(), 14));
        out.append(keyValue("Size:", output.width() > 0 ? output.width() + " columns" : dim("unknown"), 14));
        out.append(keyValue("Animations:", env.animations() ? "on" : yellow("off"), 14));
        if (env.noColor()) out.append(keyValue("", dim("NO_COLOR is set"), 14));
        return out.toString();
    }

    // --- help ---

    private String overview() {
        Map<String, List<Spec>> byGroup = new TreeMap<>();
        int width = 0;
        for (Spec spec : registry.commands()) {
            byGroup.computeIfAbsent(spec.group(), g -> new java.util.ArrayList<>()).add(spec);
            width = Math.max(width, spec.name().length());
        }

        StringBuilder out = new StringBuilder(header("Commands"));
        for (Map.Entry<String, List<Spec>> group : byGroup.entrySet()) {
            out.append(subheader(group.getKey()));
            for (Spec spec : group.getValue()) {
                out.append("  ").append(cyan(String.format("%-" + width + "s", spec.name())))
                        .append("  ").append(spec.description()).append("\n");
            }
            out.append("\n");
        }
        out.append(dim("  help <command> shows the options. TAB completes commands, options and file IDs,\n"));
        out.append(dim("  Ctrl+R searches the history, the right arrow accepts the grey suggestion.\n"));
        return out.toString();
    }

    private String describe(Spec spec) {
        StringBuilder out = new StringBuilder(header(spec.name()));
        out.append("  ").append(spec.description()).append("\n\n");
        out.append(keyValue("Usage:", CommandRegistry.usage(spec), 10));
        if (!spec.params().isEmpty()) {
            out.append("\n");
            for (Param param : spec.params()) {
                String notes = (param.required() ? yellow("required") : dim("optional"))
                        + (param.defaultValue().isEmpty() ? "" : dim(", default " + param.defaultValue()));
                out.append("  ").append(cyan(String.format("%-14s", param.signature())))
                        .append("  ").append(param.description()).append("  ").append(notes).append("\n");
            }
        }
        return out.toString();
    }
}
