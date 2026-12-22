package cc.tmp0.console;

/** Severity of a log line as the console shows it. */
public enum ConsoleLevel {
    TRACE, DEBUG, INFO, WARN, ERROR;

    /** Five characters wide, so the logger names line up. */
    String label() {
        return switch (this) {
            case TRACE -> "TRACE";
            case DEBUG -> "DEBUG";
            case INFO -> "INFO ";
            case WARN -> "WARN ";
            case ERROR -> "ERROR";
        };
    }
}
