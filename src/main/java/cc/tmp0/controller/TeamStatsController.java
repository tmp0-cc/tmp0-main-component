package cc.tmp0.controller;

import cc.tmp0.dto.TeamStats;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.service.TeamStatsService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import java.security.Principal;

/**
 * Team statistics, restricted to the Discord IDs in {@code app.team.discord-ids}.
 *
 * <p>Access control lives here rather than in the security filter chain because
 * {@link cc.tmp0.config.SecurityConfig} intentionally permits every request — the
 * service is anonymous by design and authorisation is per-route. Membership is
 * re-checked on every request; nothing about it is cached in the session.
 *
 * <p>Non-members get 404, not 403. A 403 would confirm that the page exists and
 * that the account simply lacks rights, which is more than an unauthorised visitor
 * needs to learn.
 */
@Controller
@RequiredArgsConstructor
@Slf4j
public class TeamStatsController {

    private final TeamAccessService teamAccessService;
    private final TeamStatsService teamStatsService;

    @GetMapping("/team/stats")
    public String statsPage(Principal principal, Model model) {
        if (!teamAccessService.isTeamMember(principal)) {
            return "redirect:/";
        }
        model.addAttribute("stats", teamStatsService.collect());
        model.addAttribute("teamMemberCount", teamAccessService.memberCount());
        return "team-stats";
    }

    /**
     * Same figures as JSON, so the page can refresh without a full reload and so the
     * numbers can be scraped into an external dashboard.
     */
    @GetMapping("/api/team/stats")
    @ResponseBody
    public ResponseEntity<TeamStats> statsJson(Principal principal) {
        if (!teamAccessService.isTeamMember(principal)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(teamStatsService.collect());
    }
}
