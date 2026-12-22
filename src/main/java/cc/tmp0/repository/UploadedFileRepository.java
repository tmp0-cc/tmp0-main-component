package cc.tmp0.repository;

import cc.tmp0.entity.UploadedFile;
import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface UploadedFileRepository extends JpaRepository<UploadedFile, Long> {

    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    Optional<UploadedFile> findByFileId(String fileId);

    /**
     * Find file with pessimistic lock for atomic download count increment
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT f FROM UploadedFile f WHERE f.fileId = :fileId")
    Optional<UploadedFile> findByFileIdWithLock(String fileId);

    /**
     * Atomic increment of download count - prevents race condition
     */
    @Modifying
    @Query("UPDATE UploadedFile f SET f.downloadCount = f.downloadCount + 1 WHERE f.fileId = :fileId")
    int incrementDownloadCount(String fileId);

    /**
     * Atomic increment of view count - prevents race condition
     */
    @Modifying
    @Query("UPDATE UploadedFile f SET f.viewCount = f.viewCount + 1 WHERE f.fileId = :fileId")
    int incrementViewCount(String fileId);

    /**
     * Bytes actually occupying the upload directory. Files quarantined by the virus
     * scanner are excluded: their blob is deleted from disk while the row is kept for
     * the status message, so counting them would permanently inflate the used quota.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COALESCE(SUM(f.fileSize), 0) FROM UploadedFile f "
            + "WHERE f.scanStatus IS NULL OR f.scanStatus <> 'INFECTED'")
    Long getTotalStorageUsed();

    /**
     * Minimal projection for cleanup: the two fields needed to purge a file from
     * disk and from the metadata cache. Avoids hydrating full entities for what
     * can be thousands of rows per sweep.
     */
    interface FileRef {
        String getFileId();
        String getStoredFileName();
        /** Needed by the expiry sweep to report freed bytes without hydrating the entity. */
        Long getFileSize();
        /** Needed by the expiry sweep to report the file-type dimension. */
        String getOriginalFileName();
    }

    /** Expired files, as cleanup refs only */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f.fileId AS fileId, f.storedFileName AS storedFileName, f.fileSize AS fileSize, "
            + "f.originalFileName AS originalFileName FROM UploadedFile f WHERE f.expiresAt < :now")
    List<FileRef> findExpiredFileRefs(LocalDateTime now);

    /**
     * Files that have reached their max download limit, as cleanup refs only
     * (maxDownloads is set and downloadCount >= maxDownloads)
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f.fileId AS fileId, f.storedFileName AS storedFileName, f.fileSize AS fileSize, "
            + "f.originalFileName AS originalFileName FROM UploadedFile f "
            + "WHERE f.maxDownloads IS NOT NULL AND f.downloadCount >= f.maxDownloads")
    List<FileRef> findFileRefsReachedMaxDownloads();

    /** All stored file names, for reconciling the upload directory against the DB */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f.storedFileName FROM UploadedFile f")
    List<String> findAllStoredFileNames();

    /**
     * Batch delete expired files directly in database
     */
    @Modifying
    @Query("DELETE FROM UploadedFile f WHERE f.expiresAt < :now")
    int deleteExpiredFiles(LocalDateTime now);

    /**
     * Deletes exactly these files. The sweep lists the files to remove and then removes
     * them; deleting by the same condition again instead removed rows that had met it in
     * between, without anyone knowing which stored files went with them.
     */
    @Modifying
    @Query("DELETE FROM UploadedFile f WHERE f.fileId IN :fileIds")
    int deleteByFileIds(java.util.Collection<String> fileIds);

    /** Find files by scan status (used by admin shell) */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    List<UploadedFile> findByScanStatus(String scanStatus);

    /** Find all uploads by Discord user ID (for dashboard) */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f FROM UploadedFile f WHERE f.discordUserId = :discordUserId ORDER BY f.uploadedAt DESC")
    List<UploadedFile> findByDiscordUserId(String discordUserId);

    /** Unlink all uploads from a Discord user (account deletion) */
    @Modifying
    @Query("UPDATE UploadedFile f SET f.discordUserId = NULL WHERE f.discordUserId = :discordUserId")
    int unlinkDiscordUser(String discordUserId);

    /** Recent file IDs for shell tab-completion */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f.fileId FROM UploadedFile f ORDER BY f.uploadedAt DESC LIMIT :limit")
    List<String> findRecentFileIds(int limit);

    /**
     * Update virus scan status for a file
     */
    @Modifying
    @Query("UPDATE UploadedFile f SET f.scanStatus = :status, f.scanResult = :result, f.scannedAt = :scannedAt WHERE f.fileId = :fileId")
    int updateScanStatus(String fileId, String status, String result, LocalDateTime scannedAt);

    /**
     * Unexpired files whose scan failed or seems to have got lost. Least recently tried first,
     * so files that keep failing cannot starve the others out of the batch.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT f.fileId FROM UploadedFile f
            WHERE f.expiresAt > :now
              AND ((f.scanStatus = 'ERROR' AND f.scannedAt < :errorCutoff)
                OR (f.scanStatus = 'PENDING' AND f.uploadedAt < :pendingCutoff))
            ORDER BY COALESCE(f.scannedAt, f.uploadedAt) ASC
            LIMIT :limit
            """)
    List<String> findFileIdsAwaitingScanRetry(LocalDateTime now, LocalDateTime errorCutoff,
                                              LocalDateTime pendingCutoff, int limit);

    // ---------------------------------------------------------------------
    // Team statistics - live state of what is stored right now.
    // These complement the analytics_events time series: events answer "what
    // happened", these answer "what is here". Both are needed, because an event
    // stream cannot be replayed for state that predates it.
    // ---------------------------------------------------------------------

    /**
     * Whole-table snapshot in one scan. Every figure the stats page shows about
     * currently-stored files comes from here rather than from a dozen count queries.
     *
     * <p>Bytes exclude quarantined files, matching {@link #getTotalStorageUsed()}:
     * their blob is already gone from disk while the row is kept for the status
     * message, so counting them would overstate usage.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT COUNT(f)                                                                     AS totalFiles,
                   COALESCE(SUM(CASE WHEN f.scanStatus IS NULL OR f.scanStatus <> 'INFECTED'
                                     THEN f.fileSize ELSE 0L END), 0L)                          AS totalBytes,
                   COALESCE(SUM(CASE WHEN f.expiresAt > :now THEN 1L ELSE 0L END), 0L)          AS activeFiles,
                   COALESCE(SUM(CASE WHEN f.expiresAt <= :now THEN 1L ELSE 0L END), 0L)         AS expiredPending,
                   COALESCE(SUM(CASE WHEN f.clientEncrypted = true THEN 1L ELSE 0L END), 0L)    AS encryptedFiles,
                   COALESCE(SUM(CASE WHEN f.burnAfterReading = true THEN 1L ELSE 0L END), 0L)   AS burnFiles,
                   COALESCE(SUM(CASE WHEN f.passwordHash IS NOT NULL THEN 1L ELSE 0L END), 0L)  AS passwordFiles,
                   COALESCE(SUM(CASE WHEN f.maxDownloads IS NOT NULL THEN 1L ELSE 0L END), 0L)  AS limitedFiles,
                   COALESCE(SUM(CASE WHEN f.discordUserId IS NOT NULL THEN 1L ELSE 0L END), 0L) AS ownedFiles,
                   COALESCE(SUM(CASE WHEN f.executable = true THEN 1L ELSE 0L END), 0L)         AS executableFiles,
                   COALESCE(SUM(CASE WHEN f.flagged = true THEN 1L ELSE 0L END), 0L)            AS flaggedFiles,
                   COALESCE(SUM(f.downloadCount), 0L)                                           AS lifetimeDownloads,
                   COALESCE(SUM(f.viewCount), 0L)                                               AS lifetimeViews,
                   COALESCE(MAX(f.fileSize), 0L)                                                AS largestFile,
                   COALESCE(SUM(CASE WHEN f.expiresAt > :now AND f.expiresAt <= :nextHour
                                     THEN 1L ELSE 0L END), 0L)                                  AS expiringNextHour,
                   COALESCE(SUM(CASE WHEN f.expiresAt > :now AND f.expiresAt <= :nextDay
                                     THEN 1L ELSE 0L END), 0L)                                  AS expiringNextDay
            FROM UploadedFile f
            """)
    FileSnapshot snapshot(LocalDateTime now, LocalDateTime nextHour, LocalDateTime nextDay);

    interface FileSnapshot {
        long getTotalFiles();
        long getTotalBytes();
        long getActiveFiles();
        long getExpiredPending();
        long getEncryptedFiles();
        long getBurnFiles();
        long getPasswordFiles();
        long getLimitedFiles();
        long getOwnedFiles();
        long getExecutableFiles();
        long getFlaggedFiles();
        long getLifetimeDownloads();
        long getLifetimeViews();
        long getLargestFile();
        long getExpiringNextHour();
        long getExpiringNextDay();
    }

    /** Virus scan outcome distribution across stored files. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COALESCE(f.scanStatus, 'UNKNOWN') AS label, COUNT(f) AS count "
            + "FROM UploadedFile f GROUP BY f.scanStatus ORDER BY COUNT(f) DESC")
    List<LabelCount> countByScanStatus();

    /** Content-type mix of what is stored, most common first. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f.contentType AS label, COUNT(f) AS count "
            + "FROM UploadedFile f GROUP BY f.contentType ORDER BY COUNT(f) DESC LIMIT :limit")
    List<LabelCount> topContentTypes(int limit);

    /**
     * Readable content stored more than once right now, by the hash of the bytes as received.
     * Encrypted uploads never appear: their ciphertext, and so its hash, differs every time.
     * Independent of who uploaded, so it also covers uploads from before the last restart,
     * which the in-memory bot tracking has forgotten.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT f.originalHash AS hash, COUNT(f) AS copies, COALESCE(SUM(f.fileSize), 0L) AS bytes,
                   MIN(f.uploadedAt) AS firstAt, MAX(f.uploadedAt) AS lastAt
            FROM UploadedFile f
            WHERE f.originalHash IS NOT NULL AND f.expiresAt > :now
            GROUP BY f.originalHash
            HAVING COUNT(f) >= :minCopies
            ORDER BY COUNT(f) DESC
            LIMIT :limit
            """)
    List<StoredDuplicate> storedDuplicates(LocalDateTime now, long minCopies, int limit);

    interface StoredDuplicate {
        String getHash();
        long getCopies();
        long getBytes();
        LocalDateTime getFirstAt();
        LocalDateTime getLastAt();
    }

    /** Stored copies per content hash, for the hashes the bot tracking currently lists. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("""
            SELECT f.originalHash AS hash, COUNT(f) AS copies, COALESCE(SUM(f.fileSize), 0L) AS bytes,
                   MIN(f.uploadedAt) AS firstAt, MAX(f.uploadedAt) AS lastAt
            FROM UploadedFile f
            WHERE f.originalHash IN :hashes
            GROUP BY f.originalHash
            """)
    List<StoredDuplicate> storedCopiesOf(Collection<String> hashes);

    /** Every stored file with this content, matched on the received or the stored bytes. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT f.fileId FROM UploadedFile f WHERE f.originalHash = :hash OR f.fileHash = :hash")
    List<String> findFileIdsByContentHash(String hash);

    /**
     * Lifetimes people chose for the files stored right now, in whole hours (1, 6, 12, 24,
     * 72, ...). The expiry is set from the moment of upload, so rounding the gap between
     * the two lands exactly on the option that was picked.
     *
     * <p>Native because JPQL has no portable timestamp difference.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query(value = """
            SELECT CAST(ROUND(EXTRACT(EPOCH FROM (expires_at - uploaded_at)) / 3600) AS integer) AS hours,
                   COUNT(*) AS count,
                   CAST(COALESCE(SUM(file_size), 0) AS bigint) AS bytes
            FROM uploaded_files
            WHERE expires_at > :now AND uploaded_at IS NOT NULL
            GROUP BY hours
            """, nativeQuery = true)
    List<LifetimeCount> lifetimesOfActiveFiles(LocalDateTime now);

    interface LifetimeCount {
        Integer getHours();
        long getCount();
        long getBytes();
    }

    /**
     * Uploads still present that were created inside a window. Undercounts by design:
     * anything already expired or deleted is gone. Used only to show history from
     * before analytics events existed, never as the primary figure.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COUNT(f) FROM UploadedFile f WHERE f.uploadedAt >= :since")
    long countUploadedSince(LocalDateTime since);

    /** Shared projection for simple label/count groupings. */
    interface LabelCount {
        String getLabel();
        long getCount();
    }
}
