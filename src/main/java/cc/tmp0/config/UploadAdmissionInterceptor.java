package cc.tmp0.config;

import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.util.IpUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Counts an upload against its rate limit before the upload is received.
 *
 * <p>The controllers used to do this, but a controller only runs once its arguments exist, and
 * the file argument exists once the container has taken in the whole multipart body and
 * written it to the temp directory. A client that had used up its ten uploads a minute could
 * therefore keep sending 2 GB bodies, each of which was received and stored in full before
 * being answered with 429. An interceptor
 * runs before the arguments are resolved, and multipart parsing is lazy
 * ({@code spring.servlet.multipart.resolve-lazily}), so here the answer comes first and the
 * body is never read.
 *
 * <p>The upload is counted here, not merely looked at: two hundred uploads arriving together
 * would all see a free slot otherwise. A request that got through carries {@link #COUNTED},
 * and the controller does not count it again.
 */
@Component
@RequiredArgsConstructor
public class UploadAdmissionInterceptor implements HandlerInterceptor, WebMvcConfigurer {

    /** Request attribute: this upload has passed its rate limit. */
    public static final String COUNTED = "cc.tmp0.uploadCounted";

    private static final String WEB_UPLOAD = "/api/upload";
    private static final String API_UPLOAD = "/api/v2/upload";
    private static final String API_INIT = "/api/v2/upload/init";
    private static final String API_CHUNK = "/api/v2/upload/chunk";
    private static final String CHUNK_UPLOAD = "/api/upload/chunk";

    private final RateLimiterService rateLimiterService;
    private final AbuseDetectionService abuseDetectionService;

    /** True if this interceptor has already counted the request; the controller then must not. */
    public static boolean counted(HttpServletRequest request) {
        return Boolean.TRUE.equals(request.getAttribute(COUNTED));
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(this).addPathPatterns(WEB_UPLOAD, CHUNK_UPLOAD, API_UPLOAD, API_INIT, API_CHUNK);
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        if (!"POST".equals(request.getMethod())) {
            return true;
        }
        String clientIp = IpUtils.getClientIp(request);

        switch (routeOf(request)) {
            case WEB_UPLOAD -> {
                if (!rateLimiterService.isUploadAllowed(clientIp)) {
                    return tooManyUploads(response);
                }
            }
            case CHUNK_UPLOAD, API_CHUNK -> {
                if (!rateLimiterService.isChunkUploadAllowed(clientIp)) {
                    return tooManyUploads(response);
                }
            }
            // Starting an API upload, in one request or in chunks, is what counts as an upload
            case API_UPLOAD, API_INIT -> {
                if (!rateLimiterService.isApiUploadAllowed(clientIp)) {
                    abuseDetectionService.recordRateLimitHit(rateLimiterService.hashIp(clientIp));
                    response.setHeader("X-RateLimit-Limit", "10");
                    response.setHeader("X-RateLimit-Remaining", "0");
                    return tooManyUploads(response);
                }
            }
            default -> {
                return true;
            }
        }
        request.setAttribute(COUNTED, Boolean.TRUE);
        return true;
    }

    /**
     * Which of the routes this is, by the pattern Spring matched rather than by the
     * address as it was sent: "/api/v2/%75pload" reaches the same controller.
     */
    private static String routeOf(HttpServletRequest request) {
        Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        return pattern != null ? pattern.toString() : String.valueOf(request.getRequestURI());
    }

    private static boolean tooManyUploads(HttpServletResponse response) throws IOException {
        response.setHeader(HttpHeaders.RETRY_AFTER, "60");
        // "message" is what the web page reads, "error" what the API routes use
        String text = "Too many uploads. Please wait before trying again.";
        return refuse(response, HttpStatus.TOO_MANY_REQUESTS, "{\"success\":false,\"statusCode\":429,\"message\":\""
                + text + "\",\"error\":\"" + text + "\"}");
    }

    /** @return false, for the caller to hand on: the request ends here */
    private static boolean refuse(HttpServletResponse response, HttpStatus status, String json) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(json);
        return false;
    }
}
