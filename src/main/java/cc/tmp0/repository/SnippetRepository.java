package cc.tmp0.repository;

import cc.tmp0.entity.Snippet;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface SnippetRepository extends JpaRepository<Snippet, Long> {

    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    Optional<Snippet> findBySnippetId(String snippetId);

    /**
     * Counts one view, unless the snippet has already been viewed as often as it may be.
     * downloadCount is what maxDownloads is checked against, so it must move on
     * every content fetch — otherwise the view limit never triggers.
     *
     * <p>The limit is part of the statement on purpose. Checking it in Java first and
     * counting afterwards let any number of requests that arrived together all pass the
     * check: a paste limited to one view could be read several times.
     *
     * @return 1 if this view was counted, 0 if the limit was already reached or the snippet is gone
     */
    @Modifying
    @Query("UPDATE Snippet s SET s.downloadCount = s.downloadCount + 1, s.viewCount = s.viewCount + 1 "
            + "WHERE s.snippetId = :snippetId AND (s.maxDownloads IS NULL OR s.downloadCount < s.maxDownloads)")
    int recordContentAccess(String snippetId);

    /**
     * Deletes a burn-after-reading snippet as the act of reading it.
     *
     * @return 1 for the one reader who got it, 0 for everyone who came at the same moment
     */
    @Modifying
    @Query("DELETE FROM Snippet s WHERE s.snippetId = :snippetId")
    int deleteClaiming(String snippetId);

    /**
     * Get total storage used by all snippets (sum of charCount)
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COALESCE(SUM(s.charCount), 0) FROM Snippet s")
    Long getTotalStorageUsed();

    /**
     * Get count of all active snippets
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COUNT(s) FROM Snippet s")
    long countActiveSnippets();

    /** Batch delete expired snippets directly in database */
    @Modifying
    @Query("DELETE FROM Snippet s WHERE s.expiresAt < :now")
    int deleteExpiredSnippets(LocalDateTime now);

    /** Batch delete snippets that reached max downloads */
    @Modifying
    @Query("DELETE FROM Snippet s WHERE s.maxDownloads IS NOT NULL AND s.downloadCount >= s.maxDownloads")
    int deleteSnippetsReachedMaxDownloads();

    /** Find all snippets by Discord user ID (for dashboard) */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT s FROM Snippet s WHERE s.discordUserId = :discordUserId ORDER BY s.uploadedAt DESC")
    List<Snippet> findByDiscordUserId(String discordUserId);

    /** Unlink all snippets from a Discord user (account deletion) */
    @Modifying
    @Query("UPDATE Snippet s SET s.discordUserId = NULL WHERE s.discordUserId = :discordUserId")
    int unlinkDiscordUser(String discordUserId);

    /** Recent snippet IDs for shell tab-completion */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT s.snippetId FROM Snippet s ORDER BY s.uploadedAt DESC LIMIT :limit")
    List<String> findRecentSnippetIds(int limit);

    // ---------------------------------------------------------------------
    // Team statistics - live state of the paste feature.
    // ---------------------------------------------------------------------

    /** Whole-table snapshot in one scan, mirroring UploadedFileRepository.snapshot(). */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT COUNT(s)                                                                     AS totalSnippets,
                   COALESCE(SUM(s.charCount), 0L)                                               AS totalChars,
                   COALESCE(SUM(s.lineCount), 0L)                                               AS totalLines,
                   COALESCE(SUM(CASE WHEN s.expiresAt > :now THEN 1L ELSE 0L END), 0L)          AS activeSnippets,
                   COALESCE(SUM(CASE WHEN s.expiresAt <= :now THEN 1L ELSE 0L END), 0L)         AS expiredPending,
                   COALESCE(SUM(CASE WHEN s.clientEncrypted = true THEN 1L ELSE 0L END), 0L)    AS encryptedSnippets,
                   COALESCE(SUM(CASE WHEN s.burnAfterReading = true THEN 1L ELSE 0L END), 0L)   AS burnSnippets,
                   COALESCE(SUM(CASE WHEN s.passwordHash IS NOT NULL THEN 1L ELSE 0L END), 0L)  AS passwordSnippets,
                   COALESCE(SUM(CASE WHEN s.discordUserId IS NOT NULL THEN 1L ELSE 0L END), 0L) AS ownedSnippets,
                   COALESCE(SUM(s.downloadCount), 0L)                                           AS lifetimeDownloads,
                   COALESCE(SUM(s.viewCount), 0L)                                               AS lifetimeViews,
                   COALESCE(MAX(s.charCount), 0L)                                               AS largestSnippet,
                   COALESCE(SUM(CASE WHEN s.expiresAt > :now AND s.expiresAt <= :nextDay
                                     THEN 1L ELSE 0L END), 0L)                                  AS expiringNextDay
            FROM Snippet s
            """)
    SnippetSnapshot snapshot(LocalDateTime now, LocalDateTime nextDay);

    interface SnippetSnapshot {
        long getTotalSnippets();
        long getTotalChars();
        long getTotalLines();
        long getActiveSnippets();
        long getExpiredPending();
        long getEncryptedSnippets();
        long getBurnSnippets();
        long getPasswordSnippets();
        long getOwnedSnippets();
        long getLifetimeDownloads();
        long getLifetimeViews();
        long getLargestSnippet();
        long getExpiringNextDay();
    }

    /** Language mix of stored snippets, most common first. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT s.language AS label, COUNT(s) AS count "
            + "FROM Snippet s GROUP BY s.language ORDER BY COUNT(s) DESC LIMIT :limit")
    List<UploadedFileRepository.LabelCount> topLanguages(int limit);

    /** Snippets still present that were created inside a window. Undercounts, see file equivalent. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COUNT(s) FROM Snippet s WHERE s.uploadedAt >= :since")
    long countCreatedSince(LocalDateTime since);

    /**
     * Size and language of snippets about to be swept, so expiry events carry the same
     * dimensions as creation events. Runs immediately before the batch delete; a row
     * count alone could not tell which languages or how many characters were freed.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT s.charCount AS charCount, s.language AS language FROM Snippet s WHERE s.expiresAt < :now")
    List<ExpiringSnippet> findExpiredSnippetRefs(LocalDateTime now);

    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT s.charCount AS charCount, s.language AS language FROM Snippet s "
            + "WHERE s.maxDownloads IS NOT NULL AND s.downloadCount >= s.maxDownloads")
    List<ExpiringSnippet> findSnippetRefsReachedMaxViews();

    interface ExpiringSnippet {
        Integer getCharCount();
        String getLanguage();
    }
}
