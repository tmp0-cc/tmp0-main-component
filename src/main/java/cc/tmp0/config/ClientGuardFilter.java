package cc.tmp0.config;

import cc.tmp0.analytics.Dimensions;
import cc.tmp0.analytics.Visitors;
import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.BotPatternService;
import cc.tmp0.security.ClientSignals;
import cc.tmp0.security.ClientSignals.Signal;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.util.IpUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

/**
 * Refuses blocked clients and gathers what each request did for {@link BotPatternService}.
 *
 * <p>The client is identified by the HMAC hash of its address, computed once here with the
 * same key the rate limiter uses, so a block set on the team page and the rate limiter agree
 * on who someone is. The raw address goes no further than this method.
 *
 * <p>Blocks apply to everything but static assets and the team's own pages: a team member
 * who shares an address with a bot (an office NAT, a test run) must still be able to reach
 * the page that lifts the block.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ClientGuardFilter extends OncePerRequestFilter {

    private final RateLimiterService rateLimiterService;
    private final AbuseDetectionService abuseDetectionService;
    private final BotPatternService botPatternService;

    /** Served as files, never worth judging a client by. */
    private static final List<String> STATIC_PREFIXES = List.of(
            "/css/", "/js/", "/vendor/", "/favicon.png", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/actuator");

    /**
     * Requested by browsers on their own: a 404 here says nothing about the client.
     */
    private static final List<String> BROWSER_PROBES = List.of(
            "/favicon", "/apple-touch-icon", "/.well-known/", "/manifest", "/browserconfig.xml", "/site.webmanifest");

    /** Never blocked, so a team member can always lift a block. */
    private static final List<String> EXEMPT_PREFIXES = List.of("/team", "/login", "/oauth2", "/logout");

    /** Paths whose 404 means an id that does not exist, rather than a page that does not. */
    private static final List<String> LOOKUP_PREFIXES = List.of("/d/", "/s/", "/paste/", "/api/");

    private static final Set<String> WRITE_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path == null || STATIC_PREFIXES.stream().anyMatch(path::startsWith);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        String client = clientOf(request);
        ClientSignals.Collected collected = ClientSignals.open(request);
        try {
            if (client != null && !isExempt(path)) {
                var block = abuseDetectionService.findBlock(client);
                if (block.isPresent()) {
                    collected.mark(Signal.BLOCKED);
                    refuse(path, response, block.get());
                    return;
                }
            }
            if (WRITE_METHODS.contains(request.getMethod()) && !path.startsWith("/api/")
                    && !isExempt(path) && Visitors.isAutomated(request.getHeader("User-Agent"))) {
                collected.mark(Signal.SCRIPTED_WRITE);
            }

            chain.doFilter(request, response);

            if (response.getStatus() == HttpStatus.NOT_FOUND.value() && !collected.has(Signal.LOOKUP_MISS)) {
                if (LOOKUP_PREFIXES.stream().anyMatch(path::startsWith)) {
                    collected.mark(Signal.LOOKUP_MISS);
                } else if (BROWSER_PROBES.stream().noneMatch(path::startsWith)) {
                    collected.probe(Dimensions.routeOf(path));
                }
            }
        } finally {
            try {
                botPatternService.record(client, collected);
            } catch (RuntimeException e) {
                // Detection is a side effect; it must never fail the request it observed
                log.debug("Could not record bot signals", e);
            }
        }
    }

    private String clientOf(HttpServletRequest request) {
        String ip = IpUtils.getClientIp(request);
        return ip == null || ip.isBlank() ? null : rateLimiterService.hashIp(ip);
    }

    private static boolean isExempt(String path) {
        return EXEMPT_PREFIXES.stream().anyMatch(path::startsWith);
    }

    private static void refuse(String path, HttpServletResponse response, AbuseDetectionService.Block block)
            throws IOException {
        response.setStatus(HttpStatus.FORBIDDEN.value());
        long remaining = block.remainingSeconds();
        if (remaining > 0) {
            response.setHeader("Retry-After", String.valueOf(remaining));
        }
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        String message = "Access from your network has been blocked because of automated abuse.";
        if (path.startsWith("/api/")) {
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"success\":false,\"status\":403,\"error\":\"" + message + "\"}");
        } else {
            response.setContentType(MediaType.TEXT_PLAIN_VALUE);
            response.getWriter().write(message + (remaining > 0
                    ? " Please try again in " + (remaining / 60 + 1) + " minutes." : ""));
        }
    }
}
