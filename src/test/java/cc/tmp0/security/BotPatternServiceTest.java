package cc.tmp0.security;

import cc.tmp0.security.ClientSignals.UploadKind;
import org.junit.jupiter.api.Test;

import java.time.Clock;

import static org.assertj.core.api.Assertions.assertThat;

/** The private tolerance moves the public base thresholds. */
class BotPatternServiceTest {

    @Test
    void aHigherToleranceNeedsMoreRepetitionsForAFinding() {
        assertThat(findingsAfter(3, 1.0)).isEqualTo(1);
        assertThat(findingsAfter(5, 2.0)).isZero();
        assertThat(findingsAfter(6, 2.0)).isEqualTo(1);
    }

    private static long findingsAfter(int uploads, double tolerance) {
        BotPatternService service = new BotPatternService(Clock.systemUTC(), tolerance);
        for (int i = 0; i < uploads; i++) {
            ClientSignals.Collected request = new ClientSignals.Collected();
            request.upload(UploadKind.FILE, "id" + i, ClientSignals.CONTENT_PREFIX + "abc", 10);
            service.record("client", request);
        }
        return service.suspiciousClients().stream().mapToLong(c -> c.findings().size()).sum();
    }
}
