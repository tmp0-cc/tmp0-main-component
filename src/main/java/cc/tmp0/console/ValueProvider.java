package cc.tmp0.console;

import java.util.List;

/**
 * Supplies the values TAB offers for an option, such as the IDs of recent files.
 *
 * <p>Runs on the console thread while the admin is typing, so it has to be quick and must not throw.
 */
@FunctionalInterface
public interface ValueProvider {

    /** Values that start with {@code prefix}, best first. */
    List<String> suggest(String prefix);
}
