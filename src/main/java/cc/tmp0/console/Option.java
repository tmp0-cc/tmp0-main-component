package cc.tmp0.console;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Describes one parameter of a {@link Command} method.
 *
 * <p>The admin can pass it as {@code --long value}, {@code --long=value}, {@code -s value}, or
 * simply by position ({@code files info abc123}). A {@code boolean} parameter is a flag and needs no
 * value. A {@code String[]} parameter collects every remaining positional word.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.PARAMETER)
public @interface Option {

    /** Name of the {@code --long} form. */
    String longName();

    /** Name of the {@code -s} form, or {@code '\0'} for none. */
    char shortName() default '\0';

    boolean required() default false;

    /** Used when the admin leaves the option out; empty means "no default". */
    String defaultValue() default "";

    String description() default "";

    /**
     * Name of a {@link ValueProvider} bean whose values TAB offers for this option, such as
     * {@code "fileIdCompletion"}; empty means "no suggestions".
     */
    String completionProvider() default "";
}
