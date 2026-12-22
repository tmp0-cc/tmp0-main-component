package cc.tmp0.controller;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.analytics.Dimensions;
import cc.tmp0.analytics.Visitors;
import cc.tmp0.dto.BlogPost;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.service.AnalyticsService;
import cc.tmp0.service.BlogFeed;
import cc.tmp0.service.BlogService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.ResponseBody;

import java.security.Principal;
import java.time.Duration;
import java.time.ZoneId;
import java.util.List;
import java.util.Optional;

/**
 * The public blog. Drafts behave like missing posts for everyone outside the team, so a
 * draft's address can be shared inside the team without leaking it.
 */
@Controller
@RequiredArgsConstructor
public class BlogController {

    private static final MediaType RSS = MediaType.parseMediaType("application/rss+xml;charset=UTF-8");
    private static final int FEED_SIZE = 20;
    private static final ZoneId ZONE = ZoneId.of("Europe/Berlin");

    private final BlogService blogService;
    private final TeamAccessService teamAccessService;
    private final AnalyticsService analyticsService;

    @Value("${app.blog.site-url:https://tmp0.cc}")
    private String siteUrl;

    @GetMapping("/blog")
    public String index(Principal principal, Model model) {
        model.addAttribute("posts", blogService.published());
        model.addAttribute("isTeamMember", teamAccessService.isTeamMember(principal));
        model.addAttribute("siteUrl", siteUrl());
        return "blog";
    }

    @GetMapping("/blog/{slug}")
    public String post(@PathVariable String slug, Principal principal, Model model,
                       HttpServletRequest request, HttpServletResponse response) {
        boolean teamMember = teamAccessService.isTeamMember(principal);
        model.addAttribute("isTeamMember", teamMember);
        model.addAttribute("siteUrl", siteUrl());

        Optional<BlogPost> found = blogService.find(slug).filter(post -> !post.draft() || teamMember);
        if (found.isEmpty()) {
            response.setStatus(HttpServletResponse.SC_NOT_FOUND);
            return "blog-post";
        }
        BlogPost post = found.get();
        model.addAttribute("post", post);
        recordView(post, teamMember, request);

        // Neighbours among published posts only; a draft has none
        List<BlogPost> published = blogService.published();
        int index = published.indexOf(post);
        if (index >= 0) {
            model.addAttribute("newer", index > 0 ? published.get(index - 1) : null);
            model.addAttribute("older", index < published.size() - 1 ? published.get(index + 1) : null);
        }
        return "blog-post";
    }

    @GetMapping("/blog/rss.xml")
    @ResponseBody
    public ResponseEntity<String> feed() {
        List<BlogPost> latest = blogService.published().stream().limit(FEED_SIZE).toList();
        return ResponseEntity.ok()
                .contentType(RSS)
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(10)).cachePublic())
                .body(BlogFeed.rss(latest, siteUrl(), ZONE));
    }

    /**
     * Counts one read of a published post for the team statistics. Left out: the team's own
     * visits (they open posts to write and check them), HEAD requests, browser prefetches,
     * and crawlers and link previews, which would otherwise outnumber the readers.
     */
    private void recordView(BlogPost post, boolean teamMember, HttpServletRequest request) {
        if (post.draft() || teamMember || !"GET".equals(request.getMethod())) {
            return;
        }
        if (Visitors.isPrefetch(request.getHeader("Sec-Purpose"), request.getHeader("Purpose"))
                || Visitors.isAutomated(request.getHeader("User-Agent"))) {
            return;
        }
        analyticsService.record(AnalyticsEventType.BLOG_POST_VIEW, Dimensions.blogPost(post.slug()));
    }

    private String siteUrl() {
        return siteUrl.endsWith("/") ? siteUrl.substring(0, siteUrl.length() - 1) : siteUrl;
    }
}
