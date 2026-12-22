package cc.tmp0.console;

/** Thrown by a command to close the console. The server itself keeps running. */
public final class ExitRequested extends RuntimeException {

    public ExitRequested() {
        super("console closed", null, false, false);
    }
}
