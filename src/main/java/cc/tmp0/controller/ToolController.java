package cc.tmp0.controller;

import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.DnsLeakService;
import cc.tmp0.util.IpUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;

import java.util.List;
import java.util.Map;

/**
 * The privacy tools. They run in the visitor's browser and the server only delivers the pages,
 * except for the two leak tests: they need someone to say from outside what can be seen.
 *
 * <p>To add one: an entry in {@link #GROUPS} and a fragment of the same name in
 * {@code fragments/tools.html}. Slugs contain no digits and stay within 20 characters, or
 * {@link cc.tmp0.analytics.Dimensions#routeOf} counts their page views as {@code /tools/*}.
 */
@Controller
@RequiredArgsConstructor
public class ToolController {

    public static final String DNS_LEAK = "dns-leak";

    private final DnsLeakService dnsLeakService;
    private final RateLimiterService rateLimiterService;

    public record Tool(String slug, String name, String summary, String icon) {}

    public record Group(String name, String summary, List<Tool> tools) {}

    public static final List<Group> GROUPS = List.of(
            new Group("Clean up", "Find and remove what a file gives away", List.of(
                    new Tool("metadata", "Metadata viewer and remover",
                            "See the hidden data in photos and documents, and take it out", "fa-eraser"),
                    new Tool("scanner", "File privacy scanner",
                            "Search a file for personal data, passwords and other risks", "fa-magnifying-glass"),
                    new Tool("redactor", "Image redactor",
                            "Black out names, faces or numbers for good", "fa-marker"))),
            new Group("Encrypt", "Only someone with the password can read it", List.of(
                    new Tool("file-encryption", "File encryption",
                            "Encrypt a file, or decrypt one", "fa-file-shield"),
                    new Tool("text-encryption", "Text encryption",
                            "Turn a message into text that is safe to send anywhere", "fa-lock"),
                    new Tool("steganography", "Steganography",
                            "Hide text and files in a picture, sound, PDF or video", "fa-image"))),
            new Group("Passwords", "Made on your device, known only to you", List.of(
                    new Tool("password", "Password generator",
                            "Random passwords in the length and characters you need", "fa-key"),
                    new Tool("passphrase", "Passphrase generator",
                            "Random words that are easier to remember and to say", "fa-dice"))),
            new Group("Fingerprints", "Tell whether two files are the same", List.of(
                    new Tool("hash", "Hash generator",
                            "SHA-256, SHA-512, SHA-3 and BLAKE3 of a file or text", "fa-fingerprint"),
                    new Tool("integrity", "File integrity checker",
                            "Compare a file with its published checksum", "fa-file-circle-check"))),
            new Group("Your browser", "What websites learn about you", List.of(
                    new Tool("fingerprint", "Browser fingerprint test",
                            "See what makes your browser recognisable without cookies", "fa-user-secret"),
                    new Tool("webrtc", "WebRTC leak test",
                            "Check whether your real address shows despite a VPN", "fa-tower-broadcast"),
                    new Tool(DNS_LEAK, "DNS leak test",
                            "Find out who looks up the names of the sites you visit", "fa-route"))));

    /** The DNS leak test needs a zone of its own and is left out where none is configured. */
    private List<Group> groups() {
        return dnsLeakService.isEnabled() ? GROUPS : GROUPS.stream()
                .map(group -> new Group(group.name(), group.summary(),
                        group.tools().stream().filter(tool -> !tool.slug().equals(DNS_LEAK)).toList()))
                .toList();
    }

    @GetMapping("/tools")
    public String overview(Model model) {
        model.addAttribute("groups", groups());
        return "tools";
    }

    @GetMapping("/tools/{slug}")
    public String tool(@PathVariable String slug, Model model, HttpServletResponse response) {
        return groups().stream().flatMap(group -> group.tools().stream())
                .filter(tool -> tool.slug().equals(slug))
                .findFirst()
                .map(tool -> {
                    model.addAttribute("tool", tool);
                    if (slug.equals(DNS_LEAK)) { // the page has to ask for names in the zone
                        String csp = "Content-Security-Policy";
                        response.setHeader(csp, response.getHeader(csp).replace("connect-src 'self'",
                                "connect-src 'self' https://*." + dnsLeakService.zone()));
                    }
                    return "tool";
                })
                .orElseGet(() -> {
                    response.setStatus(HttpServletResponse.SC_NOT_FOUND);
                    return overview(model);
                });
    }

    /** The address this website sees, for comparison; an IPv6 address as its network. */
    @GetMapping("/api/tools/address")
    public ResponseEntity<Map<String, Object>> address(HttpServletRequest request) {
        String client = IpUtils.getClientIp(request);
        return rateLimiterService.allowApiRequest(client) ? fresh(Map.of("address", client)) : tooManyRequests();
    }

    @PostMapping("/api/tools/dns-leak")
    public ResponseEntity<Map<String, Object>> startDnsLeakTest(HttpServletRequest request) {
        if (!dnsLeakService.isEnabled()) {
            return error(HttpStatus.NOT_FOUND, "This server does not offer the DNS leak test.");
        }
        if (!rateLimiterService.allowApiRequest(IpUtils.getClientIp(request))) {
            return tooManyRequests();
        }
        String token = dnsLeakService.start();
        return fresh(Map.of("token", token, "names", dnsLeakService.namesOf(token)));
    }

    @GetMapping("/api/tools/dns-leak/{token}")
    public ResponseEntity<Map<String, Object>> dnsLeakResult(@PathVariable String token, HttpServletRequest request) {
        if (!dnsLeakService.isEnabled()) {
            return error(HttpStatus.NOT_FOUND, "This server does not offer the DNS leak test.");
        }
        return rateLimiterService.allowApiRequest(IpUtils.getClientIp(request))
                ? fresh(Map.of("resolvers", dnsLeakService.resolversOf(token))) : tooManyRequests();
    }

    private static ResponseEntity<Map<String, Object>> fresh(Map<String, Object> body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private static ResponseEntity<Map<String, Object>> tooManyRequests() {
        return error(HttpStatus.TOO_MANY_REQUESTS, "Too many requests. Please wait.");
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
        var response = ResponseEntity.status(status).cacheControl(CacheControl.noStore());
        if (status == HttpStatus.TOO_MANY_REQUESTS) {
            response.header(HttpHeaders.RETRY_AFTER, "60");
        }
        return response.body(Map.of("success", false, "error", message, "statusCode", status.value()));
    }
}
