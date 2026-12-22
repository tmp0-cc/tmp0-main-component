package cc.tmp0.dto;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * One blog post as read from its Markdown file.
 *
 * @param slug           URL name and file name without {@code .md}
 * @param summary        one or two sentences for the post list, the lead and the RSS feed;
 *                       falls back to the first paragraph when the file has none
 * @param markdown       the body as written
 * @param html           the body rendered with raw HTML escaped, safe for {@code th:utext}
 * @param readingMinutes rounded up, at least 1
 */
public record BlogPost(
        String slug,
        String title,
        LocalDate date,
        String tag,
        String summary,
        boolean draft,
        String markdown,
        String html,
        int readingMinutes) {

    // English on purpose: the site is English, whatever the visitor's browser asks for
    private static final DateTimeFormatter DISPLAY_DATE = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH);

    public String displayDate() {
        return DISPLAY_DATE.format(date);
    }
}
