package cc.tmp0.controller;

import cc.tmp0.analytics.StatsFormat;
import cc.tmp0.config.StorageConfig;
import cc.tmp0.dto.BotReport;
import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.BotPatternService;
import cc.tmp0.security.CsrfTokenService;
import cc.tmp0.security.DiscordIdHasher;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.security.UploadPatternService;
import cc.tmp0.service.AnalyticsService;
import cc.tmp0.service.BotReportService;
import cc.tmp0.service.DiscordOAuthService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.security.Principal;
import java.time.LocalDateTime;
import java.util.List;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The bot page renders as a table with filter and pages, and the bulk measures reach every ticked client. */
@WebMvcTest(TeamBotsController.class)
@AutoConfigureMockMvc(addFilters = false)
@Import({StorageConfig.class, StatsFormat.class}) // the body-size filter needs the first, the page the second
class TeamBotsControllerTest {

    private static final String A = "a".repeat(64);
    private static final String B = "b".repeat(64);
    private static final Principal MEMBER = () -> "member";

    @Autowired
    private MockMvc mvc;

    @MockitoBean private TeamAccessService teamAccess;
    @MockitoBean private BotReportService reports;
    @MockitoBean private CsrfTokenService csrf;
    @MockitoBean private UploadPatternService uploadPatterns;
    // Needed by the filters, advices and interceptors a web slice brings along
    @MockitoBean private RateLimiterService rateLimiter;
    @MockitoBean private AbuseDetectionService abuse;
    @MockitoBean private BotPatternService patterns;
    @MockitoBean private DiscordOAuthService discordOAuth;
    @MockitoBean private DiscordIdHasher discordIdHasher;
    @MockitoBean private AnalyticsService analytics;

    @BeforeEach
    void member() {
        when(teamAccess.isTeamMember(any())).thenReturn(true);
        when(csrf.validateToken(any(), any())).thenReturn(true);
        when(csrf.generateToken(any())).thenReturn("token");
        when(reports.targets(any(), anyBoolean(), any())).thenCallRealMethod();
    }

    @Test
    void rendersTheClientsAsATableWithFilterAndPages() throws Exception {
        when(reports.report("high", 2, 1)).thenReturn(report());

        mvc.perform(get("/team/stats/bots").param("level", "high").param("page", "2").principal(MEMBER))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("c-aaaaaaaa")))
                .andExpect(content().string(containsString("form=\"bulk\"")))
                .andExpect(content().string(containsString("Page 2 of 3")))
                .andExpect(content().string(containsString("level=high&amp;page=1&amp;blocks=1")))
                .andExpect(content().string(containsString("level=high&amp;page=3&amp;blocks=1")))
                .andExpect(content().string(containsString("/team/stats/bots/dismiss?level=high&amp;page=2&amp;blocks=1")))
                .andExpect(content().string(containsString("blocked until restart")))
                .andExpect(content().string(containsString("high (21)")))
                // The filter travels in the query string only: a second level field would arrive as "high,high"
                .andExpect(content().string(not(containsString("name=\"level\""))))
                .andExpect(content().string(not(containsString("Pages of blocks"))));
    }

    @Test
    void blocksEveryTickedClientAndReturnsToTheSameView() throws Exception {
        when(reports.blockAll(eq(List.of(A, B)), eq("24h"), any(), any())).thenReturn(1);

        mvc.perform(post("/team/stats/bots/block").principal(MEMBER)
                        .param("client", A, B).param("duration", "24h").param("csrfToken", "token")
                        .param("level", "high").param("page", "2"))
                .andExpect(redirectedUrl("/team/stats/bots?level=high&page=2"))
                .andExpect(flash().attribute("notice",
                        "1 client(s) blocked for 24h; 1 blocked at least as long already, unchanged."));

        verify(reports).blockAll(eq(List.of(A, B)), eq("24h"), any(), any());
    }

    @Test
    void oneBadIdChangesNothing() throws Exception {
        mvc.perform(post("/team/stats/bots/dismiss").principal(MEMBER)
                        .param("client", A, "c-aaaaaaaa").param("csrfToken", "token")
                        .param("level", "javascript:alert(1)").param("page", "-3"))
                .andExpect(redirectedUrl("/team/stats/bots"))
                .andExpect(flash().attribute("error", "Not a valid client or content id."));

        verify(reports, never()).dismiss(any(), any());
    }

    @Test
    void deletesTheEntriesOfEveryTickedClient() throws Exception {
        when(reports.dismiss(anyString(), any())).thenReturn(true);

        mvc.perform(post("/team/stats/bots/dismiss").principal(MEMBER)
                        .param("client", A, B).param("csrfToken", "token"))
                .andExpect(redirectedUrl("/team/stats/bots"))
                .andExpect(flash().attribute("notice", "2 entries are deleted."));

        verify(reports, times(2)).dismiss(anyString(), any());
    }

    private static BotReport report() {
        LocalDateTime now = LocalDateTime.now();
        var finding = new BotPatternService.Finding("burst", "Burst", "40 uploads within a minute", 30);
        var activity = new BotPatternService.Activity(40, 1, 4096, 0, 0, 0, 0, 0, 0, 0, List.of());
        var block = new BotReport.Block(A, "c-aaaaaaaa", "team", "spam", "tester", now, null);
        var client = new BotReport.Client(A, "c-aaaaaaaa", 80, "high", List.of(finding), activity, now, now,
                block, 12, 13, 1, B, true, false);
        return new BotReport(now, 24, 40, 25, 21, 3, 1, "high",
                new BotReport.Page<>(List.of(client), 2, 3, 21), List.of(),
                new BotReport.Page<>(List.of(block), 1, 1, 1));
    }
}
