package cc.tmp0.analytics;

import java.util.List;
import java.util.Locale;

/**
 * Tells requests made by people from requests made by programs, for counts that are
 * meant to say how many people read something.
 *
 * <p>A blog post gets fetched far more often by machines than it is read: search engine
 * crawlers, feed readers, and above all link previews, since every post shared in Discord,
 * Slack, WhatsApp or Telegram is fetched once by that service to build the preview card.
 * Counting those would turn a post that three people opened into one that was "seen"
 * thirty times.
 *
 * <p>The check is a plain substring match on the User-Agent and errs towards not
 * counting. It only has to catch the clients that announce themselves, which is nearly
 * all of the volume; anything disguised as a browser is counted, as a browser would be.
 */
public final class Visitors {

    private Visitors() {
    }

    /** Lower-case fragments that only automated clients put in their User-Agent. */
    private static final List<String> AUTOMATED = List.of(
            "bot", "crawl", "spider", "slurp", "scrape", "preview", "fetch", "feed",
            "facebookexternalhit", "embedly", "whatsapp", "skypeuripreview", "vkshare",
            "headless", "lighthouse", "pagespeed", "phantomjs", "python", "curl", "wget",
            "httpclient", "okhttp", "go-http-client", "java/", "libwww", "axios", "node-fetch");

    /** True for an empty User-Agent and for any client that names itself as automated. */
    public static boolean isAutomated(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return true;
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        for (String fragment : AUTOMATED) {
            if (ua.contains(fragment)) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when the browser is only loading the page in advance. Chrome and Firefox mark
     * speculative loads with {@code Sec-Purpose} or the older {@code Purpose} header; the
     * person may never actually open the page.
     */
    public static boolean isPrefetch(String secPurpose, String purpose) {
        return mentionsPrefetch(secPurpose) || mentionsPrefetch(purpose);
    }

    private static boolean mentionsPrefetch(String header) {
        if (header == null) {
            return false;
        }
        String value = header.toLowerCase(Locale.ROOT);
        return value.contains("prefetch") || value.contains("prerender");
    }
}
