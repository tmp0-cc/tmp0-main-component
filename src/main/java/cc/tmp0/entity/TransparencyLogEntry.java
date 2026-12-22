package cc.tmp0.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import lombok.Builder;

import java.time.Instant;

/**
 * Transparency Log Entry - Certificate Transparency style logging
 *
 * This entity stores immutable metadata about file operations for audit purposes.
 * Only cryptographic hashes are stored - no plaintext content or personal data.
 *
 * Design principles:
 * - Append-only: Entries are never modified or deleted
 * - Hash-based: Only SHA-256 hashes stored, not actual content
 * - Merkle tree: Enables efficient proof of inclusion
 * - Signed: Each entry is cryptographically signed
 */
@Entity
// This table only ever grows, and every index is paid for on every insert, so it has the ones
// its queries use and no others:
//  - entryHash: verifying an entry looks up its predecessor by hash. Without an index that was
//    a scan of the whole log for each verification, on endpoints anyone can call.
//  - logId needs none of its own: the unique constraint on the column already is one.
//  - merkleRoot had one, and nothing ever searches by it.
// Hibernate (ddl-auto: update) adds a new index to an existing database but never removes
// one; the two that are gone from here can be dropped by hand:
//   DROP INDEX IF EXISTS idx_log_id; DROP INDEX IF EXISTS idx_merkle_root;
@Table(name = "transparency_log", indexes = {
    @Index(name = "idx_transparency_file_id", columnList = "fileId"),
    @Index(name = "idx_timestamp", columnList = "timestamp"),
    @Index(name = "idx_transparency_entry_hash", columnList = "entryHash"),
    @Index(name = "idx_operation_type", columnList = "operationType")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TransparencyLogEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * Unique log entry ID (UUID)
     */
    @Column(nullable = false, unique = true, length = 36)
    private String logId;

    /**
     * Reference to the file (not a foreign key - file may be deleted)
     */
    @Column(nullable = false, length = 12)
    private String fileId;

    /**
     * Operation type: UPLOAD, DOWNLOAD, DELETE, ACCESS
     */
    @Column(nullable = false, length = 20)
    private String operationType;

    /**
     * Unix timestamp (milliseconds) - immutable
     */
    @Column(nullable = false)
    private Long timestamp;

    /**
     * SHA-256 hash of the file content at time of operation
     */
    @Column(nullable = false, length = 64)
    private String contentHash;

    /**
     * SHA-256 hash of file metadata (filename, size, type, etc.)
     */
    @Column(nullable = false, length = 64)
    private String metadataHash;

    /**
     * Merkle tree root hash at time of this entry
     */
    @Column(nullable = false, length = 64)
    private String merkleRoot;

    /**
     * Previous entry's hash (chain link)
     */
    @Column(length = 64)
    private String previousHash;

    /**
     * Entry hash: SHA-256(logId + timestamp + contentHash + metadataHash + previousHash)
     */
    @Column(nullable = false, length = 64)
    private String entryHash;

    /**
     * HMAC-SHA256 signature of the entry
     */
    @Column(nullable = false, length = 128)
    private String signature;

    /**
     * Encryption indicator (E2EE vs server-side)
     */
    @Column(nullable = false)
    @Builder.Default
    private Boolean clientEncrypted = false;

    /**
     * File size in bytes (for statistics, no privacy concern)
     */
    @Column(nullable = false)
    private Long fileSize;

    /**
     * Proof of inclusion in Merkle tree (JSON array of hashes)
     */
    @Column(length = 2000)
    private String inclusionProof;

    /**
     * Tree size at time of this entry
     */
    @Column(nullable = false)
    @Builder.Default
    private Long treeSize = 0L;

    /**
     * Version of the logging protocol
     */
    @Column(nullable = false, length = 10)
    @Builder.Default
    private String protocolVersion = "1.0";

    /**
     * Get timestamp as Instant
     */
    public Instant getTimestampAsInstant() {
        return Instant.ofEpochMilli(timestamp);
    }
}
