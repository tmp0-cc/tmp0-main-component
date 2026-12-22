package cc.tmp0.service;

import cc.tmp0.dto.BlogPost;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

/** RSS 2.0 for the blog, with the full post in {@code content:encoded} for readers that show it. */
public final class BlogFeed {

    public static final String TITLE = "tmp0.cc Blog";
    public static final String DESCRIPTION = "How tmp0 works, what we changed and why.";

    private static final DateTimeFormatter RFC_1123 = DateTimeFormatter.RFC_1123_DATE_TIME;

    private BlogFeed() {
    }

    /**
     * @param posts   newest first, drafts already removed
     * @param siteUrl absolute, without trailing slash, e.g. {@code https://tmp0.cc}
     * @param zone    the day a post is dated starts at midnight here
     */
    public static String rss(List<BlogPost> posts, String siteUrl, ZoneId zone) {
        String blogUrl = siteUrl + "/blog";
        StringBuilder xml = new StringBuilder(4096);
        xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
                .append("<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\"")
                .append(" xmlns:content=\"http://purl.org/rss/1.0/modules/content/\">\n")
                .append("<channel>\n");
        element(xml, "title", TITLE);
        element(xml, "link", blogUrl);
        element(xml, "description", DESCRIPTION);
        element(xml, "language", "en");
        xml.append("<atom:link href=\"").append(escape(blogUrl + "/rss.xml"))
                .append("\" rel=\"self\" type=\"application/rss+xml\"/>\n");
        if (!posts.isEmpty()) {
            element(xml, "lastBuildDate", RFC_1123.format(posts.getFirst().date().atStartOfDay(zone)));
        }

        for (BlogPost post : posts) {
            String url = blogUrl + "/" + post.slug();
            xml.append("<item>\n");
            element(xml, "title", post.title());
            element(xml, "link", url);
            xml.append("<guid isPermaLink=\"true\">").append(escape(url)).append("</guid>\n");
            element(xml, "pubDate", RFC_1123.format(post.date().atStartOfDay(zone)));
            if (!post.tag().isEmpty()) {
                element(xml, "category", post.tag());
            }
            element(xml, "description", post.summary());
            element(xml, "content:encoded", post.html());
            xml.append("</item>\n");
        }

        xml.append("</channel>\n</rss>\n");
        return xml.toString();
    }

    private static void element(StringBuilder xml, String name, String text) {
        xml.append('<').append(name).append('>').append(escape(text)).append("</").append(name).append(">\n");
    }

    /** Escapes markup and drops the characters XML 1.0 does not allow at all. */
    static String escape(String text) {
        StringBuilder out = new StringBuilder(text.length() + 16);
        text.codePoints().forEach(cp -> {
            switch (cp) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&apos;");
                default -> {
                    boolean allowed = cp == 0x9 || cp == 0xA || cp == 0xD
                            || (cp >= 0x20 && cp <= 0xD7FF)
                            || (cp >= 0xE000 && cp <= 0xFFFD)
                            || (cp >= 0x10000 && cp <= 0x10FFFF);
                    if (allowed) {
                        out.appendCodePoint(cp);
                    }
                }
            }
        });
        return out.toString();
    }
}
