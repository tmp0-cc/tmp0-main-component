package cc.tmp0.repository;

import cc.tmp0.entity.TransparencyLogEntry;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import org.springframework.data.domain.Pageable;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

@Repository
public interface TransparencyLogRepository extends JpaRepository<TransparencyLogEntry, Long> {

    /**
     * Find entry by log ID
     */
    Optional<TransparencyLogEntry> findByLogId(String logId);

    /**
     * Find all entries for a file ID
     */
    List<TransparencyLogEntry> findByFileIdOrderByTimestampAsc(String fileId);

    long countByFileId(String fileId);

    /**
     * Find latest entry for a file ID
     */
    Optional<TransparencyLogEntry> findFirstByFileIdOrderByTimestampDesc(String fileId);

    /**
     * Does an entry with this hash exist? Used to verify chain integrity by hash rather
     * than by id-1: ids come from a sequence, so they can have gaps, and concurrent
     * inserts can land in a different order than the entries were chained in.
     */
    boolean existsByEntryHash(String entryHash);

    /**
     * Find entries by operation type
     */
    List<TransparencyLogEntry> findByOperationTypeOrderByTimestampDesc(String operationType);

    /**
     * Find entries within a time range
     */
    @Query("SELECT t FROM TransparencyLogEntry t WHERE t.timestamp >= :start AND t.timestamp <= :end ORDER BY t.timestamp ASC")
    List<TransparencyLogEntry> findByTimestampRange(@Param("start") Long start, @Param("end") Long end);

    /**
     * Find entry by content hash
     */
    List<TransparencyLogEntry> findByContentHash(String contentHash);

    /**
     * Count entries (for tree size)
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COUNT(t) FROM TransparencyLogEntry t")
    Long countEntries();

    /**
     * Find entries for Merkle tree construction
     */
    @Query("SELECT t FROM TransparencyLogEntry t WHERE t.id <= :maxId ORDER BY t.id ASC")
    List<TransparencyLogEntry> findForMerkleTree(@Param("maxId") Long maxId);

    /**
     * Find recent entries (for public log)
     */
    List<TransparencyLogEntry> findTop100ByOrderByTimestampDesc();

    /**
     * Find recent entries with dynamic limit (avoids fetching 100 rows then truncating in Java)
     */
    List<TransparencyLogEntry> findByOrderByTimestampDesc(Pageable pageable);

    /**
     * Get statistics
     */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT t.operationType, COUNT(t) FROM TransparencyLogEntry t GROUP BY t.operationType")
    List<Object[]> getOperationStatistics();

    /**
     * Every entry hash in order, for rebuilding the Merkle tree at startup. A stream, read
     * through a cursor, because the log only ever grows: as a list this held every hash of
     * the table in memory at once. Must be consumed inside a transaction and closed.
     */
    @QueryHints({
            @QueryHint(name = "org.hibernate.readOnly", value = "true"),
            @QueryHint(name = "org.hibernate.fetchSize", value = "1000")
    })
    @Query("SELECT t.entryHash FROM TransparencyLogEntry t ORDER BY t.id ASC")
    Stream<String> streamAllEntryHashesOrderById();
}
