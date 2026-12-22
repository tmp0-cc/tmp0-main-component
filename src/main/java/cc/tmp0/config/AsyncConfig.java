package cc.tmp0.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

@Configuration
public class AsyncConfig {

    @Bean(name = "taskExecutor")
    public Executor taskExecutor() {
        // Virtual threads with named prefix for observability in logs/thread dumps
        return Executors.newThreadPerTaskExecutor(
                Thread.ofVirtual().name("tmp0-async-", 0).factory()
        );
    }
}
