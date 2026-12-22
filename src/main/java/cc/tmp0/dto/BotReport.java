package cc.tmp0.dto;

import cc.tmp0.security.BotPatternService;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Everything the bot pattern tab shows, assembled once per request.
 *
 * <p>Clients appear only under their short pseudonymous id; {@code id} is the full HMAC hash
 * the action forms send back. No raw address is part of this record, so none can reach the
 * page by accident.
 */
public record BotReport(
        LocalDateTime generatedAt,
        long windowHours,
        int trackedClients,
        int suspiciousClients,
        int highRiskClients,
        int mediumRiskClients,
        int lowRiskClients,
        /* all, high, medium or low */
        String level,
        Page<Client> clients,
        List<Content> repeatedContent,
        Page<Block> blocks
) {

    /** One page of a longer list; {@code number} counts from 1. */
    public record Page<T>(List<T> items, int number, int pages, int total) {
        public boolean hasPrevious() {
            return number > 1;
        }

        public boolean hasNext() {
            return number < pages;
        }
    }

    /**
     * One client with at least one finding.
     *
     * @param repeatedContent  SHA-256 of the content it uploaded most often, when that is a
     *                         finding; null otherwise
     * @param repeatedContentIsFile false for paste text, which the upload blocklist does not
     *                         cover; the team can then only delete the copies
     * @param purgeableFiles   remembered files that a purge would delete
     */
    public record Client(String id, String shortId, int score, String level,
                         List<BotPatternService.Finding> findings, BotPatternService.Activity activity,
                         LocalDateTime firstSeen, LocalDateTime lastSeen, Block block, int abuseScore,
                         long purgeableFiles, long purgeablePastes,
                         String repeatedContent, boolean repeatedContentIsFile,
                         boolean repeatedContentBlocklisted) {
        public boolean isBlocked() {
            return block != null;
        }

        public boolean canPurge() {
            return purgeableFiles + purgeablePastes > 0;
        }

        public String repeatedContentShort() {
            return BotPatternService.shortHash(repeatedContent);
        }
    }

    /**
     * Content uploaded or stored more than once.
     *
     * @param uploads      uploads in the tracking window; 0 when only the database knows it
     * @param storedCopies copies stored right now
     * @param file         false for paste text, which the upload blocklist does not cover
     */
    public record Content(String hash, String shortHash, boolean file, long size, int uploads, int clients,
                          LocalDateTime firstSeen, LocalDateTime lastSeen, long storedCopies,
                          long rememberedPastes, boolean blocklisted) {
        public boolean canDelete() {
            return storedCopies + rememberedPastes > 0;
        }
    }

    /** @param until null for a block that lasts until the next restart */
    public record Block(String id, String shortId, String source, String reason, String by,
                        LocalDateTime since, LocalDateTime until) {
        public boolean isAutomatic() {
            return "automatic".equals(source);
        }
    }
}
