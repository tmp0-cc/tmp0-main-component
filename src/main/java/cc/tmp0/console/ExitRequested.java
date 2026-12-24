package cc.tmp0.console;

/** Thrown by a command to stop the server, and the console with it. */
public final class ExitRequested extends RuntimeException {

    public ExitRequested() {
        super("exit requested", null, false, false);
    }
}
