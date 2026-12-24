package cc.tmp0.controller;

import cc.tmp0.analytics.Dimensions;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.DnsLeakService;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ToolControllerTest {

    @Test
    void everyToolHasAPageAndIsCountedUnderItsOwnName() throws IOException {
        String fragments;
        try (var in = getClass().getResourceAsStream("/templates/fragments/tools.html")) {
            fragments = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        ToolController.GROUPS.stream().flatMap(group -> group.tools().stream()).forEach(tool -> {
            assertThat(fragments).contains("th:fragment=\"" + tool.slug() + "\"");
            assertThat(Dimensions.routeOf("/tools/" + tool.slug())).isEqualTo("/tools/" + tool.slug());
        });
    }

    @Test
    void everyApiRouteIsLimitedAndExplainsErrors() {
        DnsLeakService dns = mock(DnsLeakService.class);
        RateLimiterService limiter = mock(RateLimiterService.class);
        ToolController controller = new ToolController(dns, limiter);
        MockHttpServletRequest request = new MockHttpServletRequest();

        when(limiter.allowApiRequest(any())).thenReturn(true);
        Stream.of(controller.startDnsLeakTest(request), controller.dnsLeakResult("x", request))
                .forEach(answer -> assertError(answer, 404));

        when(dns.isEnabled()).thenReturn(true);
        when(limiter.allowApiRequest(any())).thenReturn(false);
        Stream.of(controller.address(request), controller.startDnsLeakTest(request), controller.dnsLeakResult("x", request))
                .forEach(answer -> {
                    assertError(answer, 429);
                    assertThat(answer.getHeaders().getFirst("Retry-After")).isEqualTo("60");
                });
    }

    private static void assertError(ResponseEntity<Map<String, Object>> answer, int status) {
        assertThat(answer.getStatusCode().value()).isEqualTo(status);
        assertThat(answer.getBody()).containsEntry("success", false).containsEntry("statusCode", status).containsKey("error");
    }
}
