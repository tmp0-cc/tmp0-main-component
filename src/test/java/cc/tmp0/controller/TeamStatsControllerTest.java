package cc.tmp0.controller;

import cc.tmp0.analytics.StatsFormat;
import cc.tmp0.config.StorageConfig;
import cc.tmp0.dto.TeamStats;
import cc.tmp0.entity.AnalyticsEvent;
import cc.tmp0.repository.AnalyticsEventRepository;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.service.AnalyticsService;
import cc.tmp0.service.BlogService;
import cc.tmp0.service.DnsLeakService;
import cc.tmp0.service.TeamStatsService;
import cc.tmp0.service.TransferSignalingHandler;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The statistics page against a real PostgreSQL, without the rest of the application. Needs Docker. */
@Testcontainers
@SpringBootTest(classes = TeamStatsControllerTest.StatsOnly.class,
        properties = "spring.jpa.hibernate.ddl-auto=create")
@AutoConfigureMockMvc(addFilters = false)
class TeamStatsControllerTest {

    @EnableAutoConfiguration
    @EntityScan("cc.tmp0.entity")
    @EnableJpaRepositories("cc.tmp0.repository")
    @Import({TeamStatsController.class, TeamStatsService.class, StatsFormat.class, StorageConfig.class})
    static class StatsOnly {}

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine");

    @Autowired private MockMvc mvc;
    @Autowired private TeamStatsService stats;
    @Autowired private AnalyticsEventRepository events;

    @MockitoBean private TeamAccessService teamAccess;
    @MockitoBean private TransferSignalingHandler transfers;
    @MockitoBean private AnalyticsService analytics;
    @MockitoBean private BlogService blog;
    @MockitoBean private DnsLeakService dnsLeak;

    @Test
    void listsEveryToolWithItsPageViews() throws Exception {
        LocalDateTime now = LocalDateTime.now();
        view("/tools", now);
        view("/tools/hash", now);
        view("/tools/hash", now.minusDays(5));
        view("/tools/hash", now.minusDays(31)); // too old
        view("/tools/webrtc", now.minusHours(5));
        view("/tools/no-such-tool", now);
        view("/toolshed", now);

        List<TeamStats.ToolViews> tools = stats.collect().tools();

        long known = ToolController.GROUPS.stream().mapToLong(group -> group.tools().size()).sum();
        assertThat(tools).hasSize((int) known + 1);
        assertThat(tools).extracting(TeamStats.ToolViews::path)
                .startsWith("/tools", "/tools/hash", "/tools/webrtc").doesNotContain("/tools/no-such-tool");
        assertThat(tools.get(0).views()).isEqualTo(new TeamStats.Window(1, 1, 1, 1, 1));
        assertThat(tools.get(1).views()).isEqualTo(new TeamStats.Window(1, 1, 1, 2, 2));
        assertThat(tools.get(2).views()).isEqualTo(new TeamStats.Window(0, 1, 1, 1, 1));
        assertThat(tools).filteredOn(tool -> !tool.enabled())
                .extracting(TeamStats.ToolViews::path).containsExactly("/tools/dns-leak");

        when(teamAccess.isTeamMember(any())).thenReturn(true);
        mvc.perform(get("/team/stats").principal(() -> "member"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("href=\"/tools/hash\">Hash generator</a>")))
                .andExpect(content().string(containsString("Not set up on this server")))
                .andExpect(content().string(containsString("not opened in 30 days")));
    }

    private void view(String route, LocalDateTime at) {
        events.save(AnalyticsEvent.builder().eventType("PAGE_VIEW").dimension(route).occurredAt(at).build());
    }
}
