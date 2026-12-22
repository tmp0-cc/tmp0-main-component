package cc.tmp0;

import cc.tmp0.console.ConsoleOutput;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
@EnableAsync
public class Tmp0Application {

    public static void main(String[] args) {
        // From the first line on, System.out and System.err go through the JLine console like the logs do
        ConsoleOutput.installSystemStreams();
        SpringApplication.run(Tmp0Application.class, args);
    }
}
