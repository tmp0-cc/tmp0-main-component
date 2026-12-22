package cc.tmp0.console;

import org.jline.reader.Parser;
import org.jline.reader.impl.DefaultParser;
import org.jline.utils.Levenshtein;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.stereotype.Component;
import org.springframework.util.ClassUtils;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

import static cc.tmp0.console.ShellFormatter.*;

/**
 * Knows every {@link Command} of the application, runs a typed line and explains what went wrong.
 *
 * <p>Parsing and quoting come from JLine's {@link DefaultParser}, the same parser the line editor uses
 * for completion, so what TAB completes is exactly what Enter runs.
 */
@Component
public final class CommandRegistry {

    private static final Logger log = LoggerFactory.getLogger(CommandRegistry.class);
    private static final Pattern NUMBER = Pattern.compile("-\\d+(\\.\\d+)?");
    private static final Set<Class<?>> SUPPORTED_TYPES = Set.of(
            String.class, int.class, Integer.class, long.class, Long.class,
            double.class, Double.class, boolean.class, Boolean.class, String[].class);

    /** One parameter of a command. */
    public record Param(String name, char shortName, boolean required, String defaultValue,
                        String description, Class<?> type, String valueProvider) {

        public boolean flag() {
            return type == boolean.class || type == Boolean.class;
        }

        public boolean rest() {
            return type == String[].class;
        }

        /** {@code --id, -i} */
        public String signature() {
            return "--" + name + (shortName != 0 ? ", -" + shortName : "");
        }
    }

    /** One runnable command. */
    public record Spec(List<String> path, String group, String description, Object bean, Method method,
                       List<Param> params) {

        /** {@code files list} */
        public String name() {
            return String.join(" ", path);
        }
    }

    /** What running a line produced. */
    public record Outcome(String text, boolean success) {
    }

    private final List<Spec> specs = new CopyOnWriteArrayList<>();
    private final Map<String, ValueProvider> providers = new ConcurrentHashMap<>();

    /** The parser shared by the line editor and by {@link #execute}. */
    public static Parser newParser() {
        return new DefaultParser()
                .eofOnUnclosedQuote(false)
                .escapeChars(new char[0])           // a backslash is just a backslash, not an escape
                .lineCommentDelims(new String[0]);  // '#' is part of a reason text, not a comment
    }

    private static final Parser PARSER = newParser();

    // --- Registration ---

    /** Registers every {@code @Command} method of the bean, and fails loudly on a mistake in one. */
    public void register(Object bean) {
        Class<?> type = ClassUtils.getUserClass(bean);
        for (Method method : type.getMethods()) {
            Command command = AnnotatedElementUtils.findMergedAnnotation(method, Command.class);
            if (command == null) continue;

            List<Param> params = new ArrayList<>();
            for (Parameter parameter : method.getParameters()) {
                Option option = parameter.getAnnotation(Option.class);
                if (option == null) {
                    throw new IllegalStateException("Parameter " + parameter.getName() + " of "
                            + type.getSimpleName() + "." + method.getName() + " needs an @Option");
                }
                if (!SUPPORTED_TYPES.contains(parameter.getType())) {
                    throw new IllegalStateException("Option --" + option.longName() + " of " + type.getSimpleName() + "."
                            + method.getName() + " has the unsupported type " + parameter.getType().getSimpleName());
                }
                params.add(new Param(option.longName(), option.shortName(), option.required(),
                        option.defaultValue(), option.description(), parameter.getType(), option.completionProvider()));
            }

            Spec spec = new Spec(List.of(command.name()), command.group(), command.description(), bean, method, List.copyOf(params));
            if (specs.stream().anyMatch(s -> equalPath(s.path(), spec.path()))) {
                throw new IllegalStateException("Two console commands are named '" + spec.name() + "'");
            }
            specs.add(spec);
        }
        specs.sort(Comparator.comparing(Spec::name));
    }

    public void registerProvider(String name, ValueProvider provider) {
        providers.put(name, provider);
    }

    /** Registers the commands and value providers among the beans of a Spring context. */
    public void registerBeans(ListableBeanFactory beans) {
        for (String name : beans.getBeanDefinitionNames()) {
            Class<?> type = beans.getType(name);
            if (type != null && hasCommands(ClassUtils.getUserClass(type))) {
                register(beans.getBean(name));
            }
        }
        beans.getBeansOfType(ValueProvider.class).forEach(this::registerProvider);
    }

    private static boolean hasCommands(Class<?> type) {
        for (Method method : type.getMethods()) {
            if (AnnotatedElementUtils.hasAnnotation(method, Command.class)) return true;
        }
        return false;
    }

    // --- Lookup ---

    public List<Spec> commands() {
        return List.copyOf(specs);
    }

    /** The command whose name is the longest start of {@code words}, or {@code null}. */
    public Spec find(List<String> words) {
        Spec best = null;
        for (Spec spec : specs) {
            if (startsWith(words, spec.path()) && (best == null || spec.path().size() > best.path().size())) {
                best = spec;
            }
        }
        return best;
    }

    /** Commands whose name continues {@code words}, for example {@code files} -> {@code files list}. */
    public List<Spec> continuing(List<String> words) {
        return specs.stream().filter(spec -> startsWith(spec.path(), words)).toList();
    }

    /** Values TAB offers for a parameter. */
    public List<String> suggestValues(Param param, String prefix) {
        ValueProvider provider = providers.get(param.valueProvider());
        if (provider == null) return List.of();
        try {
            return provider.suggest(prefix);
        } catch (RuntimeException e) {
            return List.of(); // completion must never break typing, a database hiccup included
        }
    }

    private static boolean startsWith(List<String> words, List<String> prefix) {
        if (words.size() < prefix.size()) return false;
        for (int i = 0; i < prefix.size(); i++) {
            if (!words.get(i).equalsIgnoreCase(prefix.get(i))) return false;
        }
        return true;
    }

    private static boolean equalPath(List<String> a, List<String> b) {
        return a.size() == b.size() && startsWith(a, b);
    }

    // --- Running ---

    /** Splits a line into words the way the line editor does. */
    public static List<String> words(String line) {
        List<String> words = new ArrayList<>(PARSER.parse(line, line.length(), Parser.ParseContext.UNSPECIFIED).words());
        // The parser reports the empty word at the cursor, which is no argument
        while (!words.isEmpty() && words.get(words.size() - 1).isEmpty()) {
            words.remove(words.size() - 1);
        }
        return words;
    }

    /**
     * Runs a typed line.
     *
     * @throws ExitRequested when the command asked to close the console
     */
    public Outcome execute(String line) {
        List<String> words = words(line);
        if (words.isEmpty()) return new Outcome("", true);

        Spec spec = find(words);
        if (spec == null) return new Outcome(unknown(words), false);

        Object[] values;
        try {
            values = bind(spec, words.subList(spec.path().size(), words.size()));
        } catch (UsageException e) {
            return new Outcome(error(e.getMessage()) + "\n" + dim("Usage: ") + usage(spec), false);
        }

        try {
            Object result = spec.method().invoke(spec.bean(), values);
            return new Outcome(result == null ? "" : result.toString(), true);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof ExitRequested exit) throw exit;
            log.error("Console command '{}' failed", spec.name(), cause);
            return new Outcome(error("Command failed: " + describe(cause)), false);
        } catch (IllegalAccessException | IllegalArgumentException e) {
            log.error("Console command '{}' could not be called", spec.name(), e);
            return new Outcome(error("Command could not be called: " + describe(e)), false);
        }
    }

    /** {@code files info --id|-i <id>} */
    public static String usage(Spec spec) {
        StringBuilder usage = new StringBuilder(cyan(spec.name()));
        for (Param p : spec.params()) {
            String term = p.rest()
                    ? "<" + p.name() + ">..."
                    : "--" + p.name() + (p.shortName() != 0 ? "|-" + p.shortName() : "") + (p.flag() ? "" : " <" + p.name() + ">");
            usage.append(' ').append(p.required() ? term : "[" + term + "]");
        }
        return usage.toString();
    }

    private String unknown(List<String> words) {
        String typed = String.join(" ", words);

        List<Spec> family = continuing(List.of(words.get(0)));
        if (words.size() == 1 && !family.isEmpty()) {
            StringBuilder out = new StringBuilder(info("'" + words.get(0) + "' needs one of:")).append("\n");
            for (Spec spec : family) {
                out.append("  ").append(cyan(spec.name())).append("  ").append(dim(spec.description())).append("\n");
            }
            return out.toString();
        }

        String best = null;
        int bestDistance = Integer.MAX_VALUE;
        for (Spec spec : specs) {
            // Compare as many words as the command has, so 'files lst abc' still finds 'files list'
            String candidate = spec.name();
            String attempt = String.join(" ", words.subList(0, Math.min(words.size(), spec.path().size())));
            int distance = Levenshtein.distance(attempt.toLowerCase(Locale.ROOT), candidate.toLowerCase(Locale.ROOT));
            if (distance < bestDistance) {
                bestDistance = distance;
                best = candidate;
            }
        }

        StringBuilder out = new StringBuilder(error("Unknown command: " + typed));
        if (best != null && bestDistance <= Math.max(2, best.length() / 4)) {
            out.append("\n").append(dim("Did you mean ")).append(cyan(best)).append(dim("?"));
        }
        return out.append("\n").append(dim("Type ")).append(bold("help")).append(dim(" for all commands.")).toString();
    }

    private static String describe(Throwable failure) {
        Throwable root = failure;
        while (root.getCause() != null && root.getCause() != root) root = root.getCause();
        String message = root.getMessage();
        return root.getClass().getSimpleName() + (message == null || message.isBlank() ? "" : ": " + message);
    }

    // --- Arguments ---

    private static final class UsageException extends RuntimeException {
        UsageException(String message) {
            super(message, null, false, false);
        }
    }

    private Object[] bind(Spec spec, List<String> args) {
        List<Param> params = spec.params();
        Map<Param, Object> values = new HashMap<>();
        List<String> positional = new ArrayList<>();
        boolean onlyPositional = false;

        for (int i = 0; i < args.size(); i++) {
            String arg = args.get(i);
            if (onlyPositional || !arg.startsWith("-") || arg.equals("-") || NUMBER.matcher(arg).matches()) {
                positional.add(arg);
                continue;
            }
            if (arg.equals("--")) {
                onlyPositional = true;
                continue;
            }

            Param param;
            String inline = null;
            if (arg.startsWith("--")) {
                String body = arg.substring(2);
                int eq = body.indexOf('=');
                if (eq >= 0) {
                    inline = body.substring(eq + 1);
                    body = body.substring(0, eq);
                }
                param = byName(params, body);
                if (param == null) throw new UsageException("Unknown option --" + body);
            } else {
                char letter = arg.charAt(1);
                param = byShortName(params, letter);
                if (param == null) throw new UsageException("Unknown option -" + letter);
                if (arg.length() > 2) inline = arg.charAt(2) == '=' ? arg.substring(3) : arg.substring(2);
            }

            if (param.flag() && inline == null) {
                values.put(param, Boolean.TRUE);
                continue;
            }
            if (inline == null) {
                if (i + 1 >= args.size()) throw new UsageException("Option --" + param.name() + " needs a value");
                inline = args.get(++i); // taken as the value even when it starts with '-'
            }
            values.put(param, convert(param, inline));
        }

        // Words without an option name fill the remaining parameters in the order they are declared
        Iterator<String> remaining = positional.iterator();
        for (Param param : params) {
            if (param.flag() || values.containsKey(param)) continue;
            if (param.rest()) {
                List<String> all = new ArrayList<>();
                remaining.forEachRemaining(all::add);
                if (!all.isEmpty()) values.put(param, all.toArray(String[]::new));
            } else if (remaining.hasNext()) {
                values.put(param, convert(param, remaining.next()));
            }
        }
        if (remaining.hasNext()) throw new UsageException("Unexpected argument '" + remaining.next() + "'");

        Object[] result = new Object[params.size()];
        for (int i = 0; i < result.length; i++) {
            Param param = params.get(i);
            Object value = values.get(param);
            if (value == null) {
                if (param.required()) {
                    throw new UsageException("Missing required option --" + param.name()
                            + (param.description().isEmpty() ? "" : " (" + param.description() + ")"));
                }
                value = param.defaultValue().isEmpty() ? emptyValue(param.type()) : convert(param, param.defaultValue());
            }
            result[i] = value;
        }
        return result;
    }

    private static Param byName(List<Param> params, String name) {
        return params.stream().filter(p -> p.name().equals(name)).findFirst().orElse(null);
    }

    private static Param byShortName(List<Param> params, char letter) {
        return params.stream().filter(p -> p.shortName() == letter).findFirst().orElse(null);
    }

    private static Object convert(Param param, String raw) {
        Class<?> type = param.type();
        try {
            if (type == String.class) return raw;
            if (type == int.class || type == Integer.class) return Integer.parseInt(raw.strip());
            if (type == long.class || type == Long.class) return Long.parseLong(raw.strip());
            if (type == double.class || type == Double.class) return Double.parseDouble(raw.strip());
            if (type == boolean.class || type == Boolean.class) return parseBoolean(param, raw);
            if (type == String[].class) return new String[]{raw};
        } catch (NumberFormatException e) {
            throw new UsageException("Option --" + param.name() + " expects a number, got '" + raw + "'");
        }
        throw new IllegalStateException("Unsupported option type " + type.getSimpleName() + " for --" + param.name());
    }

    private static Boolean parseBoolean(Param param, String raw) {
        return switch (raw.strip().toLowerCase(Locale.ROOT)) {
            case "true", "yes", "on", "1" -> Boolean.TRUE;
            case "false", "no", "off", "0" -> Boolean.FALSE;
            default -> throw new UsageException("Option --" + param.name() + " expects true or false, got '" + raw + "'");
        };
    }

    private static Object emptyValue(Class<?> type) {
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        if (type == double.class) return 0.0;
        if (type == boolean.class) return false;
        if (type == String[].class) return new String[0];
        return null;
    }
}
