package cc.tmp0.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Refuses state-changing requests that a browser sends on behalf of another website.
 *
 * <p>Spring Security's CSRF protection is switched off for this application, and several
 * routes that act for the signed-in account carried no token at all (deleting the account,
 * deleting an upload from the dashboard). Whether a forged request reached them with the
 * session cookie attached was left to each browser's cookie defaults.
 *
 * <p>Browsers say where a request comes from: every current one sends {@code Sec-Fetch-Site},
 * and older ones send {@code Origin} with cross-origin requests. A request that changes
 * something must come from this site's own pages. Clients that send neither header are not
 * browsers (curl, ShareX, the CLI); they carry no visitor's cookies, so there is nothing to
 * forge and they pass.
 *
 * <p>This covers every route at once, including ones added later and the ones Spring Security
 * answers itself (signing out), which is why it runs ahead of that chain. The session cookie is
 * SameSite=Lax as well (application.yml), and the forms of the team pages carry a token bound
 * to the account ({@link CsrfTokenService}); each of the three would do on its own.
 */
@Component
@Order(CrossSiteRequestFilter.ORDER)
@Slf4j
public class CrossSiteRequestFilter extends OncePerRequestFilter {

    /** After the security headers and the body limit, before Spring Security's chain (-100). */
    public static final int ORDER = SecurityHeadersFilter.ORDER + 20;

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");

    /** The public address of the site, for proxies that do not pass the Host header on. */
    private final String siteOrigin;

    private final AtomicLong nextLogAt = new AtomicLong();

    public CrossSiteRequestFilter(@Value("${app.blog.site-url:https://tmp0.cc}") String siteUrl) {
        this.siteOrigin = originOf(siteUrl);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (SAFE_METHODS.contains(request.getMethod()) || isSameSite(request)) {
            chain.doFilter(request, response);
            return;
        }

        // At most one line a minute: whoever sends these decides how many there are
        long now = System.currentTimeMillis();
        long due = nextLogAt.get();
        if (now >= due && nextLogAt.compareAndSet(due, now + 60_000)) {
            log.info("Refused a cross-site {} to {} (Sec-Fetch-Site: {}, Origin: {})", request.getMethod(),
                    request.getRequestURI(), request.getHeader("Sec-Fetch-Site"), request.getHeader("Origin"));
        }
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        String message = "Cross-site request refused";
        String path = request.getRequestURI();
        if (path != null && path.startsWith("/api/")) {
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"success\":false,\"status\":403,\"error\":\"" + message + "\"}");
        } else {
            response.setContentType(MediaType.TEXT_PLAIN_VALUE);
            response.getWriter().write(message);
        }
    }

    private boolean isSameSite(HttpServletRequest request) {
        String fetchSite = request.getHeader("Sec-Fetch-Site");
        if (fetchSite != null) {
            // "none" is a request the user started themselves (address bar, bookmark).
            // "same-site" is another host under the same domain and counts as foreign.
            return fetchSite.equalsIgnoreCase("same-origin") || fetchSite.equalsIgnoreCase("none");
        }

        String origin = request.getHeader("Origin");
        if (origin == null) {
            return true; // not a browser, or one too old to say; see the class comment
        }
        String normalized = originOf(origin);
        return normalized != null && (normalized.equals(requestOrigin(request)) || normalized.equals(siteOrigin));
    }

    /** scheme://host[:port] as the browser would write it for this request. */
    private static String requestOrigin(HttpServletRequest request) {
        String scheme = request.getScheme();
        int port = request.getServerPort();
        boolean defaultPort = ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
        return (scheme + "://" + request.getServerName() + (defaultPort ? "" : ":" + port)).toLowerCase(Locale.ROOT);
    }

    /** The origin of a URL in the same spelling as {@link #requestOrigin}; null for "null" or anything unparseable. */
    private static String originOf(String url) {
        if (url == null) {
            return null;
        }
        try {
            URI uri = URI.create(url.strip());
            if (uri.getScheme() == null || uri.getHost() == null) {
                return null;
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            int port = uri.getPort();
            boolean defaultPort = port < 0 || ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
            return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
