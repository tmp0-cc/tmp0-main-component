package cc.tmp0.console;

import cc.tmp0.repository.UploadedFileRepository;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationListener;
import org.springframework.stereotype.Component;

import java.nio.file.Path;

/**
 * Opens the admin console once the application has finished starting, so the prompt appears below the
 * startup logs and not somewhere in the middle of them, and closes it on shutdown.
 *
 * <p>Set {@code app.console.enabled=false} (env {@code CONSOLE_ENABLED}) to run without a prompt. Log
 * lines still use the console format either way.
 */
@Component
public class ConsoleShell implements ApplicationListener<ApplicationReadyEvent>, DisposableBean {

    private final ApplicationContext beans;
    private final CommandRegistry registry;
    private final UploadedFileRepository files;
    private final boolean enabled;
    private final Path historyFile;
    private final boolean animations;

    private ConsoleSession session;

    public ConsoleShell(ApplicationContext beans,
                        CommandRegistry registry,
                        UploadedFileRepository files,
                        @Value("${app.console.enabled:true}") boolean enabled,
                        @Value("${app.console.history-file:./data/console-history}") String historyFile,
                        @Value("${app.console.animations:true}") boolean animations) {
        this.beans = beans;
        this.registry = registry;
        this.files = files;
        this.enabled = enabled;
        this.historyFile = Path.of(historyFile);
        this.animations = animations;
    }

    @Override
    public synchronized void onApplicationEvent(ApplicationReadyEvent event) {
        if (!enabled || session != null) return;

        registry.registerBeans(beans);
        ConsoleOutput output = ConsoleOutput.shared();
        boolean animate = animations && output.capabilities().environment().animations();
        session = new ConsoleSession(output, registry, files::count, ConsoleSession.Settings.of(historyFile, animate), this::stop);
        session.start();
    }

    /**
     * Closes the application first and ends the JVM afterwards. With {@code System.exit} alone, JLine closes the
     * terminal at the same time, and the log lines of the shutdown are lost.
     */
    private void stop(int status) {
        try {
            SpringApplication.exit(beans);
        } finally {
            System.exit(status);
        }
    }

    @Override
    public synchronized void destroy() {
        if (session != null) {
            session.close();
            session = null;
        }
    }
}
