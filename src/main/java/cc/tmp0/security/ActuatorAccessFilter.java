package cc.tmp0.security;

import cc.tmp0.util.IpUtils;
import cc.tmp0.util.IpUtils.ProxyTrust;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * Keeps the monitoring endpoints to the people and machines that monitor.
 *
 * <p>/actuator/metrics and /actuator/prometheus were open to everyone, like every other route
 * of this deliberately login-free application. They list JVM and pool internals, request
 * counts and timings per route, and the names of every cache: a free map for anyone planning
 * to wear the service down, and a look at traffic that the rest of the code takes care not to
 * expose.
 *
 * <p>Who gets through:
 * <ul>
 *   <li>everyone, to /actuator/health (an up/down answer without details);</li>
 *   <li>a scraper on the same machine that connects directly, not through the reverse proxy;</li>
 *   <li>addresses or ranges named in {@code MANAGEMENT_ALLOWED_IPS}, for a scraper elsewhere;</li>
 *   <li>signed-in team members, in the browser.</li>
 * </ul>
 * Everyone else gets 404, as for a route that does not exist.
 *
 * <p>Two details carry the weight. The path is compared as Spring will match it, that is
 * decoded: {@code /%61ctuator/prometheus} is the same endpoint, and compared as sent it walked
 * straight past this filter. And "the same machine" means the connection itself, not the
 * remote address of the request, which a header can set (see {@link IpUtils#peerAddress}).
 */
@Component
@Order(4) // after Spring Security's chain: the last rule asks who is signed in
public class ActuatorAccessFilter extends OncePerRequestFilter {

    private static final String BASE = "/actuator";
    private static final String HEALTH = "/actuator/health";

    /** Set by a reverse proxy; a request carrying one did not come straight from this machine. */
    private static final List<String> PROXY_HEADERS = List.of(
            "X-Forwarded-For", "X-Forwarded-By", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded",
            "X-Real-IP", "CF-Connecting-IP", "Via");

    private final TeamAccessService teamAccessService;
    private final Predicate<String> allowedAddresses;

    public ActuatorAccessFilter(TeamAccessService teamAccessService,
                                @Value("${app.management.allowed-ips:}") String allowedIps) {
        this.teamAccessService = teamAccessService;
        try {
            this.allowedAddresses = IpUtils.rangeMatcher(ProxyTrust.parseRanges(allowedIps));
        } catch (RuntimeException e) {
            throw new IllegalStateException(
                    "MANAGEMENT_ALLOWED_IPS must be a comma-separated list of addresses or CIDR ranges, got: " + allowedIps, e);
        }
    }

    /**
     * The path the way the endpoint mapping reads it: percent-escapes resolved, and in lower
     * case, which only ever makes this filter apply to more. Null if it cannot be decoded.
     */
    private static String pathOf(HttpServletRequest request) {
        String raw = request.getRequestURI();
        if (raw == null) {
            return "";
        }
        try {
            String path = UriUtils.decode(raw, StandardCharsets.UTF_8);
            int parameters = path.indexOf(';');
            return (parameters >= 0 ? path.substring(0, parameters) : path).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isUnder(String path, String prefix) {
        return path.equals(prefix) || path.startsWith(prefix + "/");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = pathOf(request);
        return path != null && !isUnder(path, BASE);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = pathOf(request);
        if (path != null && (isUnder(path, HEALTH) || isAllowed(request))) {
            chain.doFilter(request, response);
            return;
        }
        response.sendError(HttpServletResponse.SC_NOT_FOUND);
    }

    private boolean isAllowed(HttpServletRequest request) {
        // Where the connection comes from, which no header can change
        String peer = IpUtils.peerAddress(request);
        if (allowedAddresses.test(peer)) {
            return true;
        }
        if (IpUtils.isLoopback(peer)) {
            String remote = request.getRemoteAddr();
            boolean passedOn = !IpUtils.isLoopback(remote)
                    || PROXY_HEADERS.stream().anyMatch(header -> request.getHeader(header) != null);
            if (!passedOn) {
                return true; // this machine itself
            }
            // A proxy on this machine vouches for the address it passed on
            if (allowedAddresses.test(remote)) {
                return true;
            }
        }
        return teamAccessService.isTeamMember(request.getUserPrincipal());
    }
}
