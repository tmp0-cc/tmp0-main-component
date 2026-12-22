package cc.tmp0.console;

import ch.qos.logback.classic.pattern.TargetLengthBasedClassNameAbbreviator;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.AppenderBase;

import java.time.Instant;

/**
 * Logback appender that hands every log event to the JLine console, so logs share the
 * {@code [date clock] tmp0 > line} format and never collide with what the admin is typing.
 *
 * <p>The event's own timestamp is shown, not the moment it was printed, so a log line that waited in the
 * queue still carries the time it happened. The terminal is opened on the first event, not when Logback
 * starts, because Logback starts before anything else in the application.
 */
public class ConsoleLogAppender extends AppenderBase<ILoggingEvent> {

    private static final int LOGGER_LENGTH = 28;

    private final TargetLengthBasedClassNameAbbreviator abbreviator =
            new TargetLengthBasedClassNameAbbreviator(LOGGER_LENGTH);

    @Override
    protected void append(ILoggingEvent event) {
        String throwable = event.getThrowableProxy() == null
                ? null
                : ThrowableProxyUtil.asString(event.getThrowableProxy());

        ConsoleOutput.shared().log(
                Instant.ofEpochMilli(event.getTimeStamp()),
                levelOf(event.getLevel().toInt()),
                abbreviator.abbreviate(event.getLoggerName()),
                event.getFormattedMessage(),
                throwable);
    }

    private static ConsoleLevel levelOf(int logbackLevel) {
        if (logbackLevel >= 40_000) return ConsoleLevel.ERROR;
        if (logbackLevel >= 30_000) return ConsoleLevel.WARN;
        if (logbackLevel >= 20_000) return ConsoleLevel.INFO;
        if (logbackLevel >= 10_000) return ConsoleLevel.DEBUG;
        return ConsoleLevel.TRACE;
    }
}
