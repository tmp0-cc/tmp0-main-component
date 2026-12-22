package cc.tmp0.config;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.analytics.Dimensions;
import cc.tmp0.service.AnalyticsService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Counts rendered HTML pages for the team statistics.
 *
 * <p>Hooks {@code postHandle} and requires a {@link ModelAndView}, which means it fires
 * exactly when a Thymeleaf template is about to render. That is a deliberate choice over
 * a servlet filter: a filter sees every request, so static assets, API calls, favicon
 * probes and health checks would all inflate the page-view figure. What is counted here
 * is what a person actually looked at.
 *
 * <p>Redirects are skipped — a redirect is a step towards a page, not a page — and so is
 * anything under {@code /api}, which is served as data rather than viewed.
 *
 * <p>The recorded dimension is the route template, never the raw path: {@code /d/aB3xY9}
 * is stored as {@code /d/*}. Keeping the id would turn this table into a record of which
 * upload was opened and when, which is precisely what the rest of the service is built
 * not to keep.
 */
@Component
@RequiredArgsConstructor
public class PageViewInterceptor implements HandlerInterceptor, WebMvcConfigurer {

    private final AnalyticsService analyticsService;

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(this);
    }

    @Override
    public void postHandle(HttpServletRequest request, HttpServletResponse response,
                           Object handler, ModelAndView modelAndView) {
        if (modelAndView == null) {
            return; // @ResponseBody, static resource, or a response already written
        }
        String viewName = modelAndView.getViewName();
        if (viewName == null || viewName.startsWith("redirect:") || viewName.startsWith("forward:")) {
            return;
        }
        String path = request.getRequestURI();
        if (path == null || path.startsWith("/api")) {
            return;
        }
        analyticsService.record(AnalyticsEventType.PAGE_VIEW, Dimensions.routeOf(path));
    }
}
