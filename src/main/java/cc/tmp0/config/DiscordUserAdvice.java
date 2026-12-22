package cc.tmp0.config;

import cc.tmp0.entity.DiscordUser;
import cc.tmp0.security.DiscordIdHasher;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.service.DiscordOAuthService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Makes Discord user info available in all Thymeleaf templates
 * as "discordAuth" model attribute.
 *
 * Uses request-scoped caching to avoid repeated DB lookups
 * when multiple templates/fragments reference discordAuth.
 */
@ControllerAdvice
@RequiredArgsConstructor
public class DiscordUserAdvice {

    private static final String REQUEST_ATTR = "cc.tmp0.discordUser.cached";

    private final DiscordOAuthService discordOAuthService;
    private final DiscordIdHasher discordIdHasher;
    private final TeamAccessService teamAccessService;

    /**
     * Whether the current visitor may see the team statistics, so templates can hide
     * a link that would only 404. Cheap enough to evaluate per request: it is a set
     * lookup against an in-memory allow-list, with no database access.
     *
     * <p>This is for display only. {@link cc.tmp0.controller.TeamStatsController}
     * re-checks membership on every request and is what actually guards the data.
     */
    @ModelAttribute("isTeamMember")
    public boolean isTeamMember(HttpServletRequest request) {
        return teamAccessService.isTeamMember(request.getUserPrincipal());
    }

    @ModelAttribute("discordAuth")
    public DiscordUser currentDiscordUser(HttpServletRequest request) {
        // Not authenticated — skip DB lookup entirely
        var principal = request.getUserPrincipal();
        if (!(principal instanceof OAuth2AuthenticationToken token)) {
            return null;
        }

        // Request-scoped cache: avoid repeated DB queries within the same request
        Object cached = request.getAttribute(REQUEST_ATTR);
        if (cached != null) {
            return cached instanceof DiscordUser du ? du : null;
        }

        String hashedId = discordIdHasher.getHashedDiscordId(token);
        DiscordUser user = hashedId != null
                ? discordOAuthService.findByHashedDiscordId(hashedId).orElse(null)
                : null;

        // Cache result (including null) to avoid re-querying
        request.setAttribute(REQUEST_ATTR, user != null ? user : Boolean.FALSE);
        return user;
    }
}
