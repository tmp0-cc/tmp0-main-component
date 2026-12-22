package cc.tmp0.security;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Component;

import java.security.Principal;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Allow-list of Discord accounts that may see the team statistics.
 *
 * <p>Configured as <em>raw</em> Discord IDs ({@code app.team.discord-ids}, env
 * {@code TEAM_DISCORD_IDS}) because that is what a person can actually copy out of
 * Discord. Nothing is persisted: the raw ID arrives on every request inside the
 * OAuth2 token and is compared in memory, so this list never widens what the
 * database stores — {@code discord_users} still holds only HMAC hashes.
 *
 * <p>Hashing the configured IDs and comparing against the stored hash would work
 * too, but would tie team membership to {@code DISCORD_HMAC_SECRET}: rotating that
 * secret would silently lock the team out. Comparing raw IDs keeps the two concerns
 * independent.
 */
@Component
@Slf4j
public class TeamAccessService {

    @Value("${app.team.discord-ids:}")
    private String configuredIds;

    private volatile Set<String> teamIds = Set.of();

    @PostConstruct
    void init() {
        teamIds = parse(configuredIds);
        if (teamIds.isEmpty()) {
            log.info("Team: no members configured (set TEAM_DISCORD_IDS to a comma-separated list of Discord IDs).");
        } else {
            log.info("Team: {} member(s) configured.", teamIds.size());
        }
    }

    /**
     * Splits on comma so the list survives a single-line .env entry. Entries that are
     * not plausible snowflake IDs are dropped with a warning rather than silently
     * kept — a typo would otherwise look like a working config that never grants access.
     */
    private Set<String> parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> valid = new LinkedHashSet<>();
        for (String candidate : Arrays.stream(raw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toCollection(LinkedHashSet::new))) {
            if (candidate.chars().allMatch(Character::isDigit) && candidate.length() >= 17 && candidate.length() <= 20) {
                valid.add(candidate);
            } else {
                log.warn("Team: ignoring malformed Discord ID '{}' — expected 17-20 digits.", candidate);
            }
        }
        return Set.copyOf(valid);
    }

    /** True when the signed-in principal is a configured team member. */
    public boolean isTeamMember(Principal principal) {
        if (teamIds.isEmpty() || !(principal instanceof OAuth2AuthenticationToken token)) {
            return false;
        }
        String rawId = token.getPrincipal().getAttribute("id");
        return rawId != null && teamIds.contains(rawId);
    }

    /** Number of configured members, for the shell and the stats page footer. */
    public int memberCount() {
        return teamIds.size();
    }
}
