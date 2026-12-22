package cc.tmp0.service;

import cc.tmp0.dto.BotReport;
import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.BotPatternService;
import cc.tmp0.security.BotPatternService.ClientAnalysis;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Paging, the level filter and which clients a measure reaches. */
class BotReportServiceTest {

    private static final String A = "a".repeat(64);
    private static final String B = "b".repeat(64);
    private static final String C = "c".repeat(64);

    private final BotPatternService patterns = mock(BotPatternService.class);
    private final AbuseDetectionService abuse = mock(AbuseDetectionService.class);
    private final BotReportService service = new BotReportService(patterns, abuse, null, null, null, null, null);

    @Test
    void pagesHoldTenRowsAndClampOutOfRangeNumbers() {
        List<Integer> rows = IntStream.rangeClosed(1, 23).boxed().toList();

        BotReport.Page<Integer> last = BotReportService.page(rows, 3, Function.identity());
        assertThat(last.items()).containsExactly(21, 22, 23);
        assertThat(last.pages()).isEqualTo(3);
        assertThat(last.total()).isEqualTo(23);
        assertThat(last.hasNext()).isFalse();
        assertThat(last.hasPrevious()).isTrue();

        assertThat(BotReportService.page(rows, 0, Function.identity()).number()).isEqualTo(1);
        assertThat(BotReportService.page(rows, 99, Function.identity()).number()).isEqualTo(3);
        assertThat(BotReportService.page(rows, 1, Function.identity()).items()).hasSize(10);

        BotReport.Page<Integer> none = BotReportService.page(List.of(), 5, Function.identity());
        assertThat(none.items()).isEmpty();
        assertThat(none.number()).isEqualTo(1);
        assertThat(none.pages()).isEqualTo(1);
    }

    @Test
    void onlyTheRowsOnThePageAreMapped() {
        List<Integer> mapped = new java.util.ArrayList<>();
        BotReportService.page(IntStream.rangeClosed(1, 23).boxed().toList(), 2, i -> {
            mapped.add(i);
            return i;
        });
        assertThat(mapped).containsExactly(11, 12, 13, 14, 15, 16, 17, 18, 19, 20);
    }

    @Test
    void unknownLevelsShowEverything() {
        assertThat(BotReportService.levelOf("high")).isEqualTo("high");
        assertThat(BotReportService.levelOf(null)).isEqualTo("all");
        assertThat(BotReportService.levelOf("HIGH")).isEqualTo("all");
        assertThat(BotReportService.levelOf("<script>")).isEqualTo("all");
    }

    @Test
    void allMatchingTakesEveryClientOfTheLevel() {
        when(patterns.suspiciousClients()).thenReturn(List.of(client(A, "high"), client(B, "low"), client(C, "high")));

        assertThat(service.targets(null, true, "high")).containsExactly(A, C);
        assertThat(service.targets(null, true, "all")).containsExactly(A, B, C);
        assertThatThrownBy(() -> service.targets(null, true, "medium"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void tickedClientsAreCheckedBeforeAnythingHappens() {
        assertThat(service.targets(List.of(A, B, A), false, null)).containsExactly(A, B);
        assertThatThrownBy(() -> service.targets(List.of(A, "not-a-hash"), false, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.targets(List.of(), false, null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.targets(null, false, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void blockingManyOnlyEverLengthens() {
        Instant now = Instant.now();
        // A: blocked until restart by a colleague; B: an automatic 15-minute block; C: not blocked
        when(abuse.findBlock(A)).thenReturn(Optional.of(new AbuseDetectionService.Block(A, now, null, "malware", "team", "x")));
        when(abuse.findBlock(B)).thenReturn(Optional.of(new AbuseDetectionService.Block(B, now, now.plusSeconds(900), "score", "automatic", null)));
        when(abuse.findBlock(C)).thenReturn(Optional.empty());

        assertThat(service.blockAll(List.of(A, B, C), "24h", "bulk", "me")).isEqualTo(2);

        verify(abuse, never()).block(eq(A), any(), any(), any());
        verify(abuse).block(B, Duration.ofHours(24), "bulk", "me");
        verify(abuse).block(C, Duration.ofHours(24), "bulk", "me");
        // An unknown duration stops everything before the first block
        assertThatThrownBy(() -> service.blockAll(List.of(C), "1y", null, "me")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void untilRestartReplacesTimedBlocksButNotAnotherUntilRestart() {
        Instant now = Instant.now();
        when(abuse.findBlock(A)).thenReturn(Optional.of(new AbuseDetectionService.Block(A, now, null, "malware", "team", "x")));
        when(abuse.findBlock(B)).thenReturn(Optional.of(new AbuseDetectionService.Block(B, now, now.plus(Duration.ofDays(7)), "spam", "team", "y")));

        assertThat(service.blockAll(List.of(A, B), "restart", null, "me")).isEqualTo(1);

        verify(abuse, never()).block(eq(A), any(), any(), any());
        verify(abuse).block(B, null, null, "me");
    }

    private static ClientAnalysis client(String id, String level) {
        return new ClientAnalysis(id, 50, level, List.of(), null, Instant.EPOCH, Instant.EPOCH, List.of(), null);
    }
}
