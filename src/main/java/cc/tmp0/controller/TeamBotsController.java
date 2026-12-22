package cc.tmp0.controller;

import cc.tmp0.security.AbuseDetectionService;
import cc.tmp0.security.CsrfTokenService;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.security.UploadPatternService;
import cc.tmp0.service.BotReportService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.UncheckedIOException;
import java.security.Principal;
import java.util.List;
import java.util.function.Supplier;

/**
 * The bot pattern tab of the team statistics, and the measures taken from it.
 *
 * <p>Same rules as the other team pages: membership is checked on every request, anyone else
 * is sent to the start page, and every change is a form POST with a single-use token that
 * only the team member the page was rendered for can redeem. One token serves all forms on
 * the page, because only one of them can be sent before the page reloads with a fresh one.
 */
@Controller
@RequestMapping("/team/stats/bots")
@RequiredArgsConstructor
@Slf4j
public class TeamBotsController {

    private static final String HOME = "redirect:/";
    private static final String PAGE = "redirect:/team/stats/bots";

    private final TeamAccessService teamAccessService;
    private final BotReportService botReportService;
    private final CsrfTokenService csrfTokenService;
    private final UploadPatternService uploadPatternService;

    @GetMapping
    public String page(Principal principal, Model model,
                       @RequestParam(required = false) String level,
                       @RequestParam(defaultValue = "1") int page,
                       @RequestParam(defaultValue = "1") int blocks) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        model.addAttribute("report", botReportService.report(level, page, blocks));
        model.addAttribute("uploadPatterns", uploadPatternService.list());
        model.addAttribute("csrfToken", csrfTokenService.generateToken(principal));
        model.addAttribute("teamMemberCount", teamAccessService.memberCount());
        return "team-bots";
    }

    // The client measures below act on one client (a row's own button) or several: the ticked
    // rows, or with all=true every client the level filter shows.

    @PostMapping("/block")
    public String block(Principal principal, RedirectAttributes flash,
                        @RequestParam(required = false) List<String> client,
                        @RequestParam(defaultValue = "false") boolean all,
                        @RequestParam(required = false) String level,
                        @RequestParam String duration,
                        @RequestParam(required = false) String reason, @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> {
            List<String> ids = botReportService.targets(client, all, level);
            int blocked = botReportService.blockAll(ids, duration, reason, nameOf(principal));
            int kept = ids.size() - blocked;
            if (ids.size() == 1) {
                return AbuseDetectionService.shortId(ids.getFirst())
                        + (blocked == 1 ? " is blocked " + describe(duration) + "." : " is blocked at least as long already; unchanged.");
            }
            return blocked + " client(s) blocked " + describe(duration)
                    + (kept > 0 ? "; " + kept + " blocked at least as long already, unchanged." : ".");
        });
    }

    @PostMapping("/dismiss")
    public String dismiss(Principal principal, RedirectAttributes flash,
                          @RequestParam(required = false) List<String> client,
                          @RequestParam(defaultValue = "false") boolean all,
                          @RequestParam(required = false) String level,
                          @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> {
            List<String> ids = botReportService.targets(client, all, level);
            long dismissed = ids.stream().filter(id -> botReportService.dismiss(id, nameOf(principal))).count();
            return dismissed == 1 ? "The entry is deleted." : dismissed + " entries are deleted.";
        });
    }

    @PostMapping("/block-address")
    public String blockAddress(Principal principal, RedirectAttributes flash,
                               @RequestParam String address, @RequestParam String duration,
                               @RequestParam(required = false) String reason,
                               @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () ->
                "The address is blocked " + describe(duration) + ". It appears here as "
                        + botReportService.blockAddress(address, duration, reason, nameOf(principal))
                        + "; the address itself was not stored.");
    }

    @PostMapping("/unblock")
    public String unblock(Principal principal, RedirectAttributes flash,
                          @RequestParam(required = false) List<String> client,
                          @RequestParam(defaultValue = "false") boolean all,
                          @RequestParam(required = false) String level,
                          @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> {
            List<String> ids = botReportService.targets(client, all, level);
            long lifted = ids.stream().filter(botReportService::unblock).count();
            if (ids.size() == 1) {
                return lifted == 1 ? "The block is lifted." : "That client was not blocked any more.";
            }
            return lifted + " block(s) lifted.";
        });
    }

    @PostMapping("/purge")
    public String purge(Principal principal, RedirectAttributes flash,
                        @RequestParam(required = false) List<String> client,
                        @RequestParam(defaultValue = "false") boolean all,
                        @RequestParam(required = false) String level,
                        @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> {
            int files = 0;
            int pastes = 0;
            for (String id : botReportService.targets(client, all, level)) {
                var purged = botReportService.purgeClient(id, nameOf(principal));
                files += purged.files();
                pastes += purged.pastes();
            }
            return "Deleted " + files + " file(s) and " + pastes + " paste(s).";
        });
    }

    @PostMapping("/content")
    public String blockContent(Principal principal, RedirectAttributes flash,
                               @RequestParam String hash, @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> {
            var purged = botReportService.blockContent(hash, nameOf(principal));
            return "Content blocked; deleted " + purged.files() + " file(s) and " + purged.pastes() + " paste(s).";
        });
    }

    @PostMapping("/patterns")
    public String addPattern(Principal principal, RedirectAttributes flash, @RequestParam String name,
                             @RequestParam(required = false) String fileName,
                             @RequestParam(required = false) String userAgent,
                             @RequestParam(required = false) Integer maxDownloads,
                             @RequestParam(required = false) String expires,
                             @RequestParam(defaultValue = "false") boolean encryptedZip,
                             @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> "Uploads matching \"" + uploadPatternService.add(name, fileName,
                userAgent, maxDownloads, expires, encryptedZip, nameOf(principal)).name() + "\" are blocked from now on.");
    }

    @PostMapping("/patterns/delete")
    public String removePattern(Principal principal, RedirectAttributes flash,
                                @RequestParam String id, @RequestParam(required = false) String csrfToken) {
        return act(principal, flash, csrfToken, () -> uploadPatternService.remove(id, nameOf(principal))
                ? "The pattern is deleted." : "That pattern was deleted already.");
    }

    /**
     * Membership, then the token, then the measure; every outcome ends on the page with a
     * notice, at the filter and pages the form was sent from.
     */
    private String act(Principal principal, RedirectAttributes flash, String csrfToken, Supplier<String> measure) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        keepView(flash);
        if (!csrfTokenService.validateToken(csrfToken, principal)) {
            flash.addFlashAttribute("error", "The form had expired. Nothing was changed; please try again.");
            return PAGE;
        }
        try {
            flash.addFlashAttribute("notice", measure.get());
        } catch (IllegalArgumentException e) {
            flash.addFlashAttribute("error", e.getMessage());
        } catch (UncheckedIOException e) {
            log.error("Bot measure failed", e);
            flash.addFlashAttribute("error", "That did not work: " + e.getMessage());
        }
        return PAGE;
    }

    /** Carries the view's filter and pages into the redirect: a known level and plain numbers only. */
    private static void keepView(RedirectAttributes flash) {
        if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes)) {
            return;
        }
        HttpServletRequest request = attributes.getRequest();
        String level = BotReportService.levelOf(request.getParameter("level"));
        if (!"all".equals(level)) {
            flash.addAttribute("level", level);
        }
        for (String name : List.of("page", "blocks")) {
            String value = request.getParameter(name);
            if (value != null && value.matches("[1-9][0-9]{0,5}")) {
                flash.addAttribute(name, value);
            }
        }
    }

    private static String describe(String duration) {
        return "restart".equals(duration) ? "until the next restart" : "for " + duration;
    }

    /** Discord username of the team member, recorded with the block. */
    private static String nameOf(Principal principal) {
        if (principal instanceof OAuth2AuthenticationToken token) {
            Object name = token.getPrincipal().getAttribute("username");
            if (name != null) {
                return name.toString();
            }
        }
        return "team";
    }
}
