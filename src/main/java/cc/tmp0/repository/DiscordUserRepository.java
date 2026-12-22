package cc.tmp0.repository;

import cc.tmp0.entity.DiscordUser;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface DiscordUserRepository extends JpaRepository<DiscordUser, Long> {

    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    Optional<DiscordUser> findByDiscordId(String discordId);

    /**
     * The account, for changing it. What {@link #findByDiscordId} returns is marked read-only,
     * and Hibernate does not write changes to such an entity back, not even on an explicit
     * save(): the login used that finder, so name, avatar and last login of an account were
     * stored on its first login and never again.
     */
    @Query("SELECT u FROM DiscordUser u WHERE u.discordId = :discordId")
    Optional<DiscordUser> findWritableByDiscordId(String discordId);

    /** Deletes accounts whose last login is older than the cutoff. */
    @Modifying
    @Query("DELETE FROM DiscordUser u WHERE u.lastLoginAt < :cutoff")
    int deleteByLastLoginAtBefore(java.time.LocalDateTime cutoff);

    /** Removes the avatar addresses stored by earlier versions; each contains a raw Discord ID. */
    @Modifying
    @Query("UPDATE DiscordUser u SET u.avatarUrl = NULL WHERE u.avatarUrl IS NOT NULL")
    int clearStoredAvatarUrls();

    // ---------------------------------------------------------------------
    // Team statistics - account figures. Counts only; no field here can be
    // traced back to a person, since discordId is already an HMAC hash.
    // ---------------------------------------------------------------------

    /** Accounts that logged in since the given instant. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COUNT(u) FROM DiscordUser u WHERE u.lastLoginAt >= :since")
    long countActiveSince(java.time.LocalDateTime since);

    /** Accounts created since the given instant. */
    @QueryHints(@QueryHint(name = "org.hibernate.readOnly", value = "true"))
    @Query("SELECT COUNT(u) FROM DiscordUser u WHERE u.createdAt >= :since")
    long countRegisteredSince(java.time.LocalDateTime since);
}
