package cc.tmp0.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Service for automatic programming language detection from file content.
 * Analyzes content patterns, shebangs, and structural elements to determine the language.
 */
@Service
@Slf4j
public class LanguageDetectionService {

    // File extension to language mapping
    private static final Map<String, String> EXTENSION_MAP = Map.ofEntries(
            Map.entry("py", "python"),
            Map.entry("js", "javascript"),
            Map.entry("ts", "typescript"),
            Map.entry("tsx", "typescript"),
            Map.entry("jsx", "javascript"),
            Map.entry("java", "java"),
            Map.entry("kt", "kotlin"),
            Map.entry("go", "go"),
            Map.entry("rs", "rust"),
            Map.entry("c", "c"),
            Map.entry("cpp", "cpp"),
            Map.entry("cc", "cpp"),
            Map.entry("h", "c"),
            Map.entry("hpp", "cpp"),
            Map.entry("cs", "csharp"),
            Map.entry("php", "php"),
            Map.entry("rb", "ruby"),
            Map.entry("sh", "bash"),
            Map.entry("bash", "bash"),
            Map.entry("zsh", "bash"),
            Map.entry("swift", "swift"),
            Map.entry("sql", "sql"),
            Map.entry("css", "css"),
            Map.entry("scss", "scss"),
            Map.entry("sass", "scss"),
            Map.entry("less", "less"),
            Map.entry("html", "html"),
            Map.entry("htm", "html"),
            Map.entry("xml", "xml"),
            Map.entry("json", "json"),
            Map.entry("yaml", "yaml"),
            Map.entry("yml", "yaml"),
            Map.entry("toml", "toml"),
            Map.entry("md", "markdown"),
            Map.entry("markdown", "markdown"),
            Map.entry("dockerfile", "dockerfile"),
            Map.entry("ini", "ini"),
            Map.entry("cfg", "ini"),
            Map.entry("conf", "ini"),
            Map.entry("properties", "properties"),
            Map.entry("lua", "lua"),
            Map.entry("pl", "perl"),
            Map.entry("r", "r"),
            Map.entry("scala", "scala"),
            Map.entry("groovy", "groovy"),
            Map.entry("gradle", "groovy"),
            Map.entry("clj", "clojure"),
            Map.entry("ex", "elixir"),
            Map.entry("exs", "elixir"),
            Map.entry("erl", "erlang"),
            Map.entry("hs", "haskell"),
            Map.entry("ml", "ocaml"),
            Map.entry("fs", "fsharp"),
            Map.entry("dart", "dart"),
            Map.entry("jl", "julia"),
            Map.entry("nim", "nim"),
            Map.entry("zig", "zig"),
            Map.entry("ps1", "powershell"),
            Map.entry("psm1", "powershell")
    );

    /*
     * Every pattern below runs on text an anonymous visitor sent, so none of them may backtrack
     * more than linearly. Two shapes are banned for that reason:
     *
     *  - "\s+.*\s+KEYWORD": three quantifiers that can all match the same run of spaces. On
     *    "import" followed by 5000 spaces that is 5000^3 / 6 steps, minutes of CPU for one
     *    request. Written here as "[ \t]++[^\n]{0,300}?[ \t]KEYWORD": the first run is never
     *    given back, and the keyword is searched for a bounded distance on the same line.
     *  - "^\s*" in MULTILINE mode, or an unbounded "[^x]*": \s and negated classes also match
     *    line breaks, so every line start scans to the end of the text. Indentation is
     *    "[ \t]*", and negated classes exclude \n or carry an upper bound.
     *
     * detectFromContent() additionally caps the total work, so a pattern added later that
     * breaks these rules costs a wrong "plain" instead of a stalled server.
     */

    // Shebang patterns
    private static final Pattern PYTHON_SHEBANG = Pattern.compile("^#!.*python", Pattern.MULTILINE);
    private static final Pattern BASH_SHEBANG = Pattern.compile("^#!.*(bash|sh|zsh)", Pattern.MULTILINE);
    private static final Pattern NODE_SHEBANG = Pattern.compile("^#!.*node", Pattern.MULTILINE);
    private static final Pattern RUBY_SHEBANG = Pattern.compile("^#!.*ruby", Pattern.MULTILINE);
    private static final Pattern PERL_SHEBANG = Pattern.compile("^#!.*perl", Pattern.MULTILINE);
    private static final Pattern PHP_SHEBANG = Pattern.compile("^#!.*php", Pattern.MULTILINE);

    // Content pattern detection
    private static final Pattern JSON_PATTERN = Pattern.compile("^[ \\t]*[\\[{]", Pattern.MULTILINE);
    private static final Pattern PHP_OPEN_TAG = Pattern.compile("^[ \\t]*<\\?php\\b", Pattern.MULTILINE);
    private static final Pattern XML_HTML_PATTERN = Pattern.compile("^[ \\t]*<[!?]?[a-zA-Z]", Pattern.MULTILINE);
    private static final Pattern HTML_DOCTYPE = Pattern.compile("<!DOCTYPE\\s+html", Pattern.CASE_INSENSITIVE);
    private static final Pattern HTML_TAGS = Pattern.compile("<(html|head|body|div|span|script|style)\\b", Pattern.CASE_INSENSITIVE);

    private static final Pattern PYTHON_PATTERNS = Pattern.compile(
            "(^def\\s+\\w+\\s*\\(|^class\\s+\\w+|^import\\s+\\w+|^from\\s+\\w+\\s+import|if\\s+__name__\\s*==)",
            Pattern.MULTILINE);

    private static final Pattern JAVASCRIPT_PATTERNS = Pattern.compile(
            "(\\bconst\\s+\\w+\\s*=|\\blet\\s+\\w+\\s*=|\\bfunction\\s+\\w+\\s*\\(|=>\\s*\\{|\\bexport\\s+(default\\s+)?|\\bimport[ \\t]++[^\\n]{0,300}?[ \\t]from\\s+['\"]|\\brequire\\s*\\(['\"])",
            Pattern.MULTILINE);

    private static final Pattern TYPESCRIPT_PATTERNS = Pattern.compile(
            "(:\\s*(string|number|boolean|any|void|never)\\b|interface\\s+\\w+\\s*\\{|type\\s+\\w+\\s*=|<[A-Z]\\w*>)",
            Pattern.MULTILINE);

    private static final Pattern JAVA_PATTERNS = Pattern.compile(
            "(^package\\s+[\\w.]+;|^import\\s+[\\w.*]+;|public\\s+(class|interface|enum)\\s+\\w+|private\\s+(static\\s+)?(final\\s+)?\\w+\\s+\\w+)",
            Pattern.MULTILINE);

    private static final Pattern KOTLIN_PATTERNS = Pattern.compile(
            "(^fun\\s+\\w+|^val\\s+\\w+|^var\\s+\\w+|^data\\s+class|^sealed\\s+class|^object\\s+\\w+)",
            Pattern.MULTILINE);

    private static final Pattern GO_PATTERNS = Pattern.compile(
            "(^package\\s+\\w+|^func\\s+\\w+|^import\\s+\\(|^type\\s+\\w+\\s+(struct|interface))",
            Pattern.MULTILINE);

    private static final Pattern RUST_PATTERNS = Pattern.compile(
            "(^fn\\s+\\w+|^let\\s+(mut\\s+)?\\w+|^struct\\s+\\w+|^impl\\s+\\w+|^use\\s+[\\w:]+|^mod\\s+\\w+)",
            Pattern.MULTILINE);

    private static final Pattern CPP_PATTERNS = Pattern.compile(
            "(^#include\\s*<[\\w/.]+>|^#include\\s*\"[\\w/.]+\"|^using\\s+namespace|^class\\s+\\w+\\s*:\\s*public|std::|cout\\s*<<|cin\\s*>>|nullptr)",
            Pattern.MULTILINE);

    private static final Pattern C_PATTERNS = Pattern.compile(
            "(^#include\\s*<[\\w/.]+\\.h>|^#define\\s+\\w+|^typedef\\s+struct|->\\w+|printf\\s*\\(|malloc\\s*\\()",
            Pattern.MULTILINE);

    private static final Pattern CSHARP_PATTERNS = Pattern.compile(
            "(^using\\s+[\\w.]+;|^namespace\\s+[\\w.]+|public\\s+class\\s+\\w+|async\\s+Task|\\bvar\\s+\\w+\\s*=)",
            Pattern.MULTILINE);

    // PHP is checked before JavaScript and Bash, so a bare "function name() {" or
    // "echo " must not match here — both are ordinary JS/shell. Keep only markers
    // those languages cannot produce.
    private static final Pattern PHP_PATTERNS = Pattern.compile(
            "(^<\\?php|\\$\\w+\\s*=|->\\w+\\(|\\barray\\s*\\(|\\bfunction\\s+\\w+\\s*\\([^)\\n]{0,300}\\)\\s*:\\s*\\w+)",
            Pattern.MULTILINE);

    // Ruby is checked before Python, so "def" alone must not match here — every
    // Python function definition would be misread as Ruby. Only keep forms Python
    // cannot produce: a parameterless def, a bang/query method, or a closing "end".
    private static final Pattern RUBY_PATTERNS = Pattern.compile(
            "(^def\\s+\\w+\\s*$|^def\\s+\\w+[!?]|^class\\s+\\w+\\s*<|^module\\s+\\w+|"
                    + "\\bdo\\s*\\|\\w+\\||\\battr_accessor\\s+:|^[ \\t]*end[ \\t]*$|"
                    + "\\bputs\\s+|\\brequire\\s+['\"]|\\belsif\\b)",
            Pattern.MULTILINE);

    private static final Pattern BASH_PATTERNS = Pattern.compile(
            "(^#!/bin/(ba)?sh|\\bif[ \\t]++\\[[^\\n]{0,300}?\\];\\s*+then|\\bfor\\s+\\w+\\s+in\\b"
                    + "|\\bcase[ \\t]++[^\\n]{0,200}?[ \\t]in\\b|\\$\\{\\w+|\\becho\\s+|\\bexport\\s+\\w+=)",
            Pattern.MULTILINE);

    private static final Pattern SQL_PATTERNS = Pattern.compile(
            "(^SELECT[ \\t]++[^\\n]{0,500}?[ \\t]FROM\\b|^INSERT\\s+INTO|^UPDATE[ \\t]++[^\\n]{0,300}?[ \\t]SET\\b|^DELETE\\s+FROM"
                    + "|^CREATE\\s+(TABLE|DATABASE|INDEX)|^ALTER\\s+TABLE)",
            Pattern.CASE_INSENSITIVE | Pattern.MULTILINE);

    private static final Pattern CSS_PATTERNS = Pattern.compile(
            "(^[ \\t]*[.#]?[\\w-]+\\s*\\{|^[ \\t]*@media\\s+|^[ \\t]*@import\\s+|:\\s*(flex|grid|block|inline|none)\\s*;)",
            Pattern.MULTILINE);

    private static final Pattern SCSS_PATTERNS = Pattern.compile(
            "(\\$[a-z_][\\w-]*\\s*:|@mixin\\s+\\w+|@include\\s+\\w+|&[.:#]|@extend\\s+)",
            Pattern.MULTILINE);

    private static final Pattern MARKDOWN_PATTERNS = Pattern.compile(
            "(^#{1,6}\\s+\\w|^[ \\t]*[-*+]\\s+\\w|^[ \\t]*\\d+\\.\\s+\\w|^```\\w*$|^>\\s+\\w|\\[\\w+\\]\\(https?://)",
            Pattern.MULTILINE);

    private static final Pattern DOCKERFILE_PATTERNS = Pattern.compile(
            "(^FROM\\s+\\w|^RUN\\s+|^COPY\\s+|^CMD\\s+\\[|^ENTRYPOINT\\s+|^ENV\\s+\\w+=|^WORKDIR\\s+|^EXPOSE\\s+\\d+)",
            Pattern.MULTILINE);

    private static final Pattern YAML_PATTERNS = Pattern.compile(
            "(^[ \\t]*\\w[\\w-]*:\\s+|^[ \\t]*-\\s+\\w[\\w-]*:|^---\\s*$)",
            Pattern.MULTILINE);

    private static final Pattern DIFF_PATTERNS = Pattern.compile(
            "(^diff\\s+--git|^---\\s+a/|^\\+\\+\\+\\s+b/|^@@\\s+-\\d+,\\d+\\s+\\+\\d+,\\d+\\s+@@|^[-+]\\s)",
            Pattern.MULTILINE);

    private static final Pattern INI_PATTERNS = Pattern.compile(
            "(^[ \\t]*\\[\\w[\\w \\t-]*\\][ \\t]*$|^[ \\t]*\\w[\\w-]*\\s*=\\s*)",
            Pattern.MULTILINE);

    private static final Pattern SWIFT_PATTERNS = Pattern.compile(
            "(^func\\s+\\w+|^var\\s+\\w+:|^let\\s+\\w+:|^class\\s+\\w+:|^struct\\s+\\w+\\s*\\{|guard\\s+let|@IBOutlet|@IBAction)",
            Pattern.MULTILINE);

    // Log file patterns - common log formats with timestamps and log levels
    private static final Pattern LOG_PATTERNS = Pattern.compile(
            "(^\\d{4}[-/]\\d{2}[-/]\\d{2}[T\\s]\\d{2}:\\d{2}:\\d{2}|" +  // Timestamp: 2024-01-15 10:30:45 or ISO format
            "^\\[\\d{4}[-/]\\d{2}[-/]\\d{2}|" +                          // [2024-01-15 ...
            "^\\d{2}[-/]\\w{3}[-/]\\d{4}:\\d{2}:\\d{2}:\\d{2}|" +        // Apache format: 15/Jan/2024:10:30:45
            "\\[(ERROR|WARN|INFO|DEBUG|TRACE|FATAL)\\]|" +              // [ERROR], [WARN], etc.
            "\\b(ERROR|WARN|WARNING|INFO|DEBUG|TRACE|FATAL)\\s*[:\\|]|" + // ERROR:, WARN |, etc.
            "\\blevel=(error|warn|info|debug|trace)|" +                  // level=error
            "\\b(logger|log4j|slf4j|logback)\\b)",                      // Logger references
            Pattern.MULTILINE | Pattern.CASE_INSENSITIVE);

    // Stacktrace patterns - exception traces from various languages
    private static final Pattern STACKTRACE_PATTERNS = Pattern.compile(
            "(^[ \\t]*at\\s+[\\w.$]+\\([\\w.$]+\\.(java|kt|scala):\\d+\\)|" + // Java/Kotlin: at com.example.Class.method(File.java:123)
            "^[ \\t]*at\\s+[\\w.$]+\\s*\\(Native Method\\)|" +              // Java: at ... (Native Method)
            "^Caused by:\\s*[\\w.$]+|" +                                    // Caused by: ExceptionClass
            "^[ \\t]+at\\s+[\\w<>$]+\\s*\\([^)\\n]*\\)|" +                  // Generic "at" pattern with parentheses
            "^[\\w.$]+(Exception|Error|Fault|Failure):\\s|" +               // ExceptionClass: message
            "^Traceback \\(most recent call last\\)|" +                     // Python traceback header
            "^[ \\t]+File \"[^\"\\n]+\", line \\d+|" +                      // Python: File "path", line 123
            "^[ \\t]+at [^\\n(]*+\\([^)\\n]+:\\d+:\\d+\\)|" +               // Node.js: at function (file:line:col)
            "^Error:[ \\t]+.+\\n[ \\t]+at\\s|" +                            // JavaScript Error with stack
            "^panic:\\s|" +                                                 // Go panic
            "^goroutine \\d+ \\[|" +                                        // Go goroutine stack
            "thread '[^'\\n]*' panicked at)",                               // Rust panic
            Pattern.MULTILINE);

    /** Longest first line looked at for a shebang; a real one is a path and maybe a flag. */
    private static final int MAX_SHEBANG_LENGTH = 200;

    /** How much of the content the patterns see. Enough signal for all of them. */
    private static final int SAMPLE_LENGTH = 5000;

    /**
     * Upper bound on character reads for one detection, across all patterns. An ordinary
     * 5 KB sample needs about a tenth of this; the bound only ever ends a pathological match.
     */
    private static final int MATCH_BUDGET = 5_000_000;

    /**
     * Detects the programming language from the file content.
     *
     * @param content The file content to analyze
     * @param filename Optional filename to help with detection (can be null)
     * @return The detected language identifier, or "plain" if unable to detect
     */
    public String detectLanguage(String content, String filename) {
        if (content == null || content.isEmpty()) {
            return "plain";
        }

        // Try filename extension first if available
        if (filename != null && !filename.isEmpty()) {
            String languageFromExt = detectFromFilename(filename);
            if (languageFromExt != null) {
                log.debug("Language detected from filename {}: {}", filename, languageFromExt);
                return languageFromExt;
            }
        }

        // Try shebang detection
        String shebangLang = detectFromShebang(content);
        if (shebangLang != null) {
            log.debug("Language detected from shebang: {}", shebangLang);
            return shebangLang;
        }

        // Try content-based detection
        String contentLang = detectFromContent(content);
        if (contentLang != null) {
            log.debug("Language detected from content analysis: {}", contentLang);
            return contentLang;
        }

        log.debug("Could not detect language, defaulting to plain");
        return "plain";
    }

    /**
     * Detects the programming language from filename/extension.
     */
    public String detectFromFilename(String filename) {
        if (filename == null || filename.isEmpty()) {
            return null;
        }

        // Handle Dockerfile specially
        String lowerFilename = filename.toLowerCase();
        if (lowerFilename.equals("dockerfile") || lowerFilename.startsWith("dockerfile.")) {
            return "dockerfile";
        }

        // Handle Makefile
        if (lowerFilename.equals("makefile") || lowerFilename.equals("gnumakefile")) {
            return "makefile";
        }

        // Get extension
        int lastDot = filename.lastIndexOf('.');
        if (lastDot > 0 && lastDot < filename.length() - 1) {
            String extension = filename.substring(lastDot + 1).toLowerCase();
            return EXTENSION_MAP.get(extension);
        }

        return null;
    }

    private String detectFromShebang(String content) {
        if (!content.startsWith("#!")) {
            return null;
        }
        int nlIndex = content.indexOf('\n');
        int end = Math.min(nlIndex == -1 ? content.length() : nlIndex, MAX_SHEBANG_LENGTH);
        String firstLine = content.substring(0, end);

        if (PYTHON_SHEBANG.matcher(firstLine).find()) return "python";
        if (BASH_SHEBANG.matcher(firstLine).find()) return "bash";
        if (NODE_SHEBANG.matcher(firstLine).find()) return "javascript";
        if (RUBY_SHEBANG.matcher(firstLine).find()) return "ruby";
        if (PERL_SHEBANG.matcher(firstLine).find()) return "perl";
        if (PHP_SHEBANG.matcher(firstLine).find()) return "php";

        return null;
    }

    private String detectFromContent(String content) {
        // The first 5 KB carry enough signal for every pattern
        String text = content.length() > SAMPLE_LENGTH ? content.substring(0, SAMPLE_LENGTH) : content;
        try {
            return matchPatterns(text, new BudgetedText(text, MATCH_BUDGET));
        } catch (MatchBudgetExceeded e) {
            log.warn("Language detection gave up after {} matching steps; treating the content as plain text",
                    MATCH_BUDGET);
            return null;
        }
    }

    /** Character reads one detection of this content costs. For the tests that keep the patterns linear. */
    long matchingSteps(String content) {
        String text = content.length() > SAMPLE_LENGTH ? content.substring(0, SAMPLE_LENGTH) : content;
        BudgetedText sample = new BudgetedText(text, Integer.MAX_VALUE);
        matchPatterns(text, sample);
        return Integer.MAX_VALUE - (long) sample.remaining[0];
    }

    /**
     * The text as the patterns see it: every character read is counted, and the match is
     * abandoned once the budget is spent. A regex cannot be interrupted any other way, and a
     * time limit would make the result depend on how busy the machine is.
     */
    private static final class BudgetedText implements CharSequence {
        private final String text;
        private final int offset;
        private final int length;
        private final int[] remaining;

        BudgetedText(String text, int budget) {
            this(text, 0, text.length(), new int[]{budget});
        }

        private BudgetedText(String text, int offset, int length, int[] remaining) {
            this.text = text;
            this.offset = offset;
            this.length = length;
            this.remaining = remaining;
        }

        @Override
        public int length() {
            return length;
        }

        @Override
        public char charAt(int index) {
            if (--remaining[0] < 0) {
                throw MatchBudgetExceeded.INSTANCE;
            }
            return text.charAt(offset + index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new BudgetedText(text, offset + start, end - start, remaining);
        }

        @Override
        public String toString() {
            return text.substring(offset, offset + length);
        }
    }

    /** Preallocated and without a stack trace: it is control flow, thrown from deep inside the matcher. */
    private static final class MatchBudgetExceeded extends RuntimeException {
        static final MatchBudgetExceeded INSTANCE = new MatchBudgetExceeded();

        private MatchBudgetExceeded() {
            super("match budget exceeded", null, false, false);
        }
    }

    /**
     * @param text   the sample as a String, for the plain string checks
     * @param sample the same sample, counted; every pattern matches against this one
     */
    private String matchPatterns(String text, CharSequence sample) {
        // JSON detection (early - very specific format)
        if (JSON_PATTERN.matcher(sample).find()) {
            String trimmed = text.trim();
            if ((trimmed.startsWith("{") && trimmed.endsWith("}")) ||
                (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
                // Additional validation: check for JSON-like structure
                if (trimmed.contains(":") && (trimmed.contains("\"") || trimmed.contains("'"))) {
                    return "json";
                }
            }
        }

        // PHP opening tag (before XML — "<?php" also matches the XML prolog pattern)
        if (PHP_OPEN_TAG.matcher(sample).find()) {
            return "php";
        }

        // HTML detection (before XML)
        if (HTML_DOCTYPE.matcher(sample).find() || HTML_TAGS.matcher(sample).find()) {
            return "html";
        }

        // XML detection
        if (XML_HTML_PATTERN.matcher(sample).find() && !HTML_TAGS.matcher(sample).find()) {
            return "xml";
        }

        // Diff/Patch detection (early - very specific)
        if (DIFF_PATTERNS.matcher(sample).find()) {
            return "diff";
        }

        // Dockerfile detection (early - very specific)
        if (DOCKERFILE_PATTERNS.matcher(sample).find()) {
            return "dockerfile";
        }

        // Language-specific patterns (order matters - more specific first)
        if (TYPESCRIPT_PATTERNS.matcher(sample).find() && JAVASCRIPT_PATTERNS.matcher(sample).find()) {
            return "typescript";
        }

        if (KOTLIN_PATTERNS.matcher(sample).find()) {
            return "kotlin";
        }

        if (JAVA_PATTERNS.matcher(sample).find()) {
            return "java";
        }

        if (GO_PATTERNS.matcher(sample).find()) {
            return "go";
        }

        if (RUST_PATTERNS.matcher(sample).find()) {
            return "rust";
        }

        if (SWIFT_PATTERNS.matcher(sample).find()) {
            return "swift";
        }

        if (CSHARP_PATTERNS.matcher(sample).find()) {
            return "csharp";
        }

        if (CPP_PATTERNS.matcher(sample).find()) {
            return "cpp";
        }

        if (C_PATTERNS.matcher(sample).find()) {
            return "c";
        }

        if (PHP_PATTERNS.matcher(sample).find()) {
            return "php";
        }

        if (RUBY_PATTERNS.matcher(sample).find()) {
            return "ruby";
        }

        if (PYTHON_PATTERNS.matcher(sample).find()) {
            return "python";
        }

        if (JAVASCRIPT_PATTERNS.matcher(sample).find()) {
            return "javascript";
        }

        if (BASH_PATTERNS.matcher(sample).find()) {
            return "bash";
        }

        if (SQL_PATTERNS.matcher(sample).find()) {
            return "sql";
        }

        if (SCSS_PATTERNS.matcher(sample).find()) {
            return "scss";
        }

        if (CSS_PATTERNS.matcher(sample).find()) {
            return "css";
        }

        if (YAML_PATTERNS.matcher(sample).find()) {
            return "yaml";
        }

        if (MARKDOWN_PATTERNS.matcher(sample).find()) {
            return "markdown";
        }

        if (INI_PATTERNS.matcher(sample).find()) {
            return "ini";
        }

        // Log detection - MUST be before stacktrace detection
        // A log file with stacktraces should be detected as "log", not "stacktrace"
        if (LOG_PATTERNS.matcher(sample).find()) {
            return "log";
        }

        // Stacktrace detection - only if not detected as log
        if (STACKTRACE_PATTERNS.matcher(sample).find()) {
            return "stacktrace";
        }

        return null;
    }
}
