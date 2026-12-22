package cc.tmp0.dto;

/**
 * What the team editor submits. Values arrive as typed; {@code BlogService.save} trims,
 * validates and fills the defaults (slug from the title, today's date).
 *
 * @param date ISO date ({@code 2026-11-05}) as sent by {@code <input type="date">}, or blank
 */
public record BlogPostInput(
        String title,
        String slug,
        String date,
        String tag,
        String summary,
        String body,
        boolean draft) {
}
