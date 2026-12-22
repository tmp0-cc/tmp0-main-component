package cc.tmp0.console;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method of a Spring bean as a command of the admin console.
 *
 * <p>{@link #name()} is the words the admin types, so {@code {"files", "list"}} becomes
 * {@code files list}. The method returns the text to show and takes its arguments through
 * {@link Option}-annotated parameters. {@link CommandRegistry} finds, parses and completes them.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface Command {

    /** The words that select this command, in order. */
    String[] name();

    /** Heading under which {@code help} lists the command. */
    String group() default "General";

    /** One line shown by {@code help} and next to the command in the completion menu. */
    String description() default "";
}
