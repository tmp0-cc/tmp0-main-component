package cc.tmp0.console;

import cc.tmp0.console.CommandRegistry.Param;
import cc.tmp0.console.CommandRegistry.Spec;
import org.jline.reader.Candidate;
import org.jline.reader.Completer;
import org.jline.reader.LineReader;
import org.jline.reader.ParsedLine;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * TAB completion for the console: command words and sub-commands, then {@code --options}, then values.
 *
 * <p>Every candidate carries its group and a description, which JLine shows next to it in the menu:
 * <pre>
 * Files
 * files delete  Delete a file by ID     files info  Show detailed info for a file
 * </pre>
 */
public final class ConsoleCompleter implements Completer {

    static final String OPTIONS_GROUP = "Options";

    private final CommandRegistry registry;

    public ConsoleCompleter(CommandRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void complete(LineReader reader, ParsedLine line, List<Candidate> candidates) {
        List<String> words = line.words();
        int index = Math.min(line.wordIndex(), words.size());
        String typed = line.word().substring(0, Math.min(line.wordCursor(), line.word().length()));
        complete(words.subList(0, index), typed, candidates);
    }

    /**
     * @param before the words in front of the one being completed
     * @param typed  the part of the current word in front of the cursor
     */
    void complete(List<String> before, String typed, List<Candidate> out) {
        Spec spec = registry.find(before);
        if (spec == null) {
            completeCommand(before, out);
        } else if (spec.path().equals(List.of("help"))) {
            completeCommand(before.subList(1, before.size()), out); // help takes a command name
        } else {
            completeArguments(spec, before.subList(spec.path().size(), before.size()), typed, out);
        }
    }

    // --- Command words ---

    private void completeCommand(List<String> typedWords, List<Candidate> out) {
        int depth = typedWords.size();
        Map<String, List<Spec>> byNext = new LinkedHashMap<>();
        for (Spec spec : registry.continuing(typedWords)) {
            if (spec.path().size() > depth) {
                byNext.computeIfAbsent(spec.path().get(depth).toLowerCase(Locale.ROOT), k -> new ArrayList<>()).add(spec);
            }
        }
        byNext.forEach((key, specs) -> {
            Spec first = specs.get(0);
            String word = first.path().get(depth);
            boolean leaf = specs.size() == 1 && first.path().size() == depth + 1;
            out.add(new Candidate(word, word, first.group(), leaf ? first.description() : subcommands(specs, depth), null, null, true));
        });
    }

    /** {@code list | delete | info}, shown for a word that opens a family of commands. */
    private static String subcommands(List<Spec> specs, int depth) {
        Set<String> names = new LinkedHashSet<>();
        for (Spec spec : specs) {
            if (spec.path().size() > depth + 1) names.add(spec.path().get(depth + 1));
        }
        return String.join(" | ", names);
    }

    // --- Options and values ---

    private void completeArguments(Spec spec, List<String> args, String typed, List<Candidate> out) {
        List<Param> params = spec.params();
        Set<Param> used = new HashSet<>();
        Param waitingForValue = null;

        for (int i = 0; i < args.size(); i++) {
            String arg = args.get(i);
            Param named = optionNamed(params, arg);
            if (named != null) {
                used.add(named);
                boolean inline = arg.contains("=");
                if (!named.flag() && !inline) {
                    if (i + 1 < args.size()) {
                        i++; // the next word is its value
                    } else {
                        waitingForValue = named; // the word being typed is its value
                    }
                }
            } else if (!arg.startsWith("-")) {
                params.stream().filter(p -> !p.flag() && !used.contains(p)).findFirst().ifPresent(used::add);
            }
        }

        if (waitingForValue != null) {
            addValues(waitingForValue, typed, out);
            return;
        }
        if (typed.startsWith("-")) {
            addOptions(params, used, out);
            return;
        }

        // A bare word is a positional value for the first parameter still open
        params.stream().filter(p -> !p.flag() && !used.contains(p) && !p.valueProvider().isEmpty())
                .findFirst().ifPresent(p -> addValues(p, typed, out));
        if (typed.isEmpty()) addOptions(params, used, out);
    }

    private static Param optionNamed(List<Param> params, String arg) {
        if (arg.startsWith("--")) {
            String name = arg.substring(2);
            int eq = name.indexOf('=');
            String bare = eq >= 0 ? name.substring(0, eq) : name;
            return params.stream().filter(p -> p.name().equals(bare)).findFirst().orElse(null);
        }
        if (arg.length() >= 2 && arg.charAt(0) == '-') {
            return params.stream().filter(p -> p.shortName() == arg.charAt(1)).findFirst().orElse(null);
        }
        return null;
    }

    private static void addOptions(List<Param> params, Set<Param> used, List<Candidate> out) {
        for (Param param : params) {
            if (used.contains(param) || param.rest()) continue;
            out.add(new Candidate("--" + param.name(), "--" + param.name(), OPTIONS_GROUP, describe(param), null, null, true));
        }
    }

    private static String describe(Param param) {
        List<String> notes = new ArrayList<>();
        if (param.shortName() != 0) notes.add("-" + param.shortName());
        if (param.required()) notes.add("required");
        if (!param.defaultValue().isEmpty()) notes.add("default " + param.defaultValue());
        String text = param.description();
        return notes.isEmpty() ? text : text + " (" + String.join(", ", notes) + ")";
    }

    private void addValues(Param param, String typed, List<Candidate> out) {
        String group = param.name();
        for (String value : registry.suggestValues(param, typed)) {
            out.add(new Candidate(value, value, group, null, null, null, true));
        }
    }
}
