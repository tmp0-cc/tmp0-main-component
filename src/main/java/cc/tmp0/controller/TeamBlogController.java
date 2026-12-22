package cc.tmp0.controller;

import cc.tmp0.dto.BlogPost;
import cc.tmp0.dto.BlogPostInput;
import cc.tmp0.security.CsrfTokenService;
import cc.tmp0.security.TeamAccessService;
import cc.tmp0.service.BlogService;
import cc.tmp0.service.BlogService.BlogValidationException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.io.UncheckedIOException;
import java.security.Principal;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.List;

/**
 * Writing the blog, for the same people who see the team statistics.
 *
 * <p>Like {@link TeamStatsController}, membership is checked on every request and anyone
 * else is sent to the start page. Every change is a plain form POST carrying a single-use
 * token from {@link CsrfTokenService}, issued to the team member the form was rendered for
 * and accepted from nobody else, because Spring's own CSRF protection is switched off for
 * this application.
 */
@Controller
@RequestMapping("/team/blog")
@RequiredArgsConstructor
@Slf4j
public class TeamBlogController {

    private static final ZoneId ZONE = ZoneId.of("Europe/Berlin");
    private static final String HOME = "redirect:/";
    private static final String LIST = "redirect:/team/blog";

    private final TeamAccessService teamAccessService;
    private final BlogService blogService;
    private final CsrfTokenService csrfTokenService;

    /** The editor's fields. {@code originalSlug} is empty for a new post. */
    public record BlogPostForm(String originalSlug, String title, String slug, String date, String tag,
                               String summary, String body, Boolean draft, String csrfToken) {

        static BlogPostForm empty() {
            return new BlogPostForm("", "", "", LocalDate.now(ZONE).toString(), "", "", "", false, null);
        }

        static BlogPostForm of(BlogPost post) {
            return new BlogPostForm(post.slug(), post.title(), post.slug(), post.date().toString(), post.tag(),
                    post.summary(), post.markdown(), post.draft(), null);
        }

        BlogPostInput toInput() {
            return new BlogPostInput(title, slug, date, tag, summary, body, Boolean.TRUE.equals(draft));
        }

        String originalSlugOrNull() {
            return originalSlug == null || originalSlug.isBlank() ? null : originalSlug.strip();
        }
    }

    @GetMapping
    public String list(Principal principal, Model model,
                       @RequestParam(required = false) String saved,
                       @RequestParam(required = false) String deleted) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        model.addAttribute("posts", blogService.all());
        model.addAttribute("blogDirectory", blogService.getDirectory().toString());
        blogService.find(saved).ifPresent(post -> model.addAttribute("savedPost", post));
        if (BlogService.isValidSlug(deleted)) {
            model.addAttribute("deletedSlug", deleted);
        }
        return "team-blog";
    }

    @GetMapping("/new")
    public String newPost(Principal principal, Model model) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        return editor(model, principal, BlogPostForm.empty(), List.of());
    }

    @GetMapping("/{slug}/edit")
    public String edit(@PathVariable String slug, Principal principal, Model model) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        return blogService.find(slug)
                .map(post -> editor(model, principal, BlogPostForm.of(post), List.of()))
                .orElse(LIST);
    }

    @PostMapping
    public String save(@ModelAttribute BlogPostForm form, Principal principal, Model model) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        if (!csrfTokenService.validateToken(form.csrfToken(), principal)) {
            return editor(model, principal, form, List.of("This form was open for too long or sent twice. "
                    + "Your text is still here; save again."));
        }
        try {
            BlogPost post = blogService.save(form.toInput(), form.originalSlugOrNull());
            return LIST + "?saved=" + post.slug();
        } catch (BlogValidationException e) {
            return editor(model, principal, form, e.getErrors());
        } catch (UncheckedIOException e) {
            log.error("Blog: saving failed", e);
            return editor(model, principal, form, List.of("The post could not be written to "
                    + blogService.getDirectory() + ". Check that the directory exists and is writable."));
        }
    }

    @PostMapping("/{slug}/delete")
    public String delete(@PathVariable String slug, @RequestParam(required = false) String csrfToken,
                         Principal principal) {
        if (!teamAccessService.isTeamMember(principal)) {
            return HOME;
        }
        if (!BlogService.isValidSlug(slug)) {
            return LIST;
        }
        if (!csrfTokenService.validateToken(csrfToken, principal)) {
            // Back to the editor with fresh tokens; nothing was deleted
            return "redirect:/team/blog/" + slug + "/edit";
        }
        try {
            blogService.delete(slug);
        } catch (UncheckedIOException e) {
            log.error("Blog: deleting {} failed", slug, e);
            return "redirect:/team/blog/" + slug + "/edit";
        }
        return LIST + "?deleted=" + slug;
    }

    private String editor(Model model, Principal principal, BlogPostForm form, List<String> errors) {
        String originalSlug = form.originalSlugOrNull();
        model.addAttribute("form", form);
        model.addAttribute("isNew", originalSlug == null);
        model.addAttribute("errors", errors);
        model.addAttribute("tags", blogService.tags());
        model.addAttribute("csrfToken", csrfTokenService.generateToken(principal));
        if (originalSlug != null) {
            model.addAttribute("deleteToken", csrfTokenService.generateToken(principal));
        }
        return "team-blog-edit";
    }
}
