package cc.tmp0.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Puts the security headers on every response.
 *
 * <p>First in the chain. It used to come after Spring Security's own filters, so whatever
 * those answered themselves went out bare: a rejected URL, a redirect to the login, the logout.
 * It also runs again when the container renders an error page, which covers requests that
 * failed before any filter saw them.
 *
 * <p>The policy goes on every response, whatever its address looks like. It used to be left
 * off for addresses ending in .js, .png and the like, on the assumption that those are files.
 */
@Component
@Order(SecurityHeadersFilter.ORDER)
public class SecurityHeadersFilter extends OncePerRequestFilter {

    /**
     * Ahead of Spring Boot's and Spring Security's filters (the form filter at -9900, the
     * security chain at -100), which answer or read some requests themselves.
     */
    public static final int ORDER = Ordered.HIGHEST_PRECEDENCE + 100;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    // Pre-computed static CSP parts — only the nonce changes per request
    private static final String CSP_PREFIX =
            "default-src 'self'; " +
            "script-src 'self' 'nonce-";
    private static final String CSP_SUFFIX =
            "' 'wasm-unsafe-eval'; " +
            "style-src 'self' 'unsafe-inline'; " +
            "font-src 'self'; " +
            "img-src 'self' data: https://cdn.discordapp.com; " +
            "connect-src 'self'; " +
            // No plugins at all; without this they would fall back to default-src 'self',
            // and "self" includes every file a stranger uploaded
            "object-src 'none'; " +
            "frame-ancestors 'none'; " +
            "form-action 'self'; " +
            "base-uri 'self';";
    // Pre-computed total CSP length for StringBuilder sizing (prefix + 22-char nonce + suffix)
    private static final int CSP_ESTIMATED_LENGTH = CSP_PREFIX.length() + 22 + CSP_SUFFIX.length();

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {

        // Per-request nonce for the inline scripts of the page that is about to be rendered
        String nonce = generateNonce();
        request.setAttribute("cspNonce", nonce);

        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("X-XSS-Protection", "1; mode=block");
        response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
        // A page that opens this site, or is opened from it, gets no handle on its window
        response.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
        response.setHeader("Permissions-Policy",
                "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()");
        response.setHeader("Content-Security-Policy",
                new StringBuilder(CSP_ESTIMATED_LENGTH).append(CSP_PREFIX).append(nonce).append(CSP_SUFFIX).toString());

        chain.doFilter(request, response);
    }

    private String generateNonce() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
