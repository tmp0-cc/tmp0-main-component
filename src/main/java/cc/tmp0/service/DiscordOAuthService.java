package cc.tmp0.service;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.entity.DiscordUser;
import cc.tmp0.repository.DiscordUserRepository;
import cc.tmp0.security.DiscordIdHasher;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

@Service
@Slf4j
public class DiscordOAuthService extends DefaultOAuth2UserService {

    private final DiscordUserRepository discordUserRepository;
    private final DiscordIdHasher discordIdHasher;
    private final AnalyticsService analyticsService;
    private final PlatformTransactionManager transactionManager;

    // Caffeine cache for Discord user lookups — keyed by HASHED discordId
    private final Cache<String, DiscordUser> userCache = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterWrite(5, TimeUnit.MINUTES)
            .build();

    public DiscordOAuthService(DiscordUserRepository discordUserRepository,
                               DiscordIdHasher discordIdHasher,
                               AnalyticsService analyticsService,
                               PlatformTransactionManager transactionManager) {
        this.discordUserRepository = discordUserRepository;
        this.discordIdHasher = discordIdHasher;
        this.analyticsService = analyticsService;
        this.transactionManager = transactionManager;
    }

    /**
     * Not @Transactional: super.loadUser() is an HTTP request to Discord, and a transaction
     * around it kept a database connection waiting on someone else's server.
     */
    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = super.loadUser(userRequest);

        String rawDiscordId = oAuth2User.getAttribute("id");
        String username = oAuth2User.getAttribute("username");

        if (rawDiscordId == null) {
            throw new OAuth2AuthenticationException("Discord user ID not found");
        }

        recordLogin(rawDiscordId, username);
        return oAuth2User;
    }

    /**
     * The address of the signed-in account's avatar, from what Discord told the session at
     * login. Built when it is shown and kept nowhere: it contains the raw Discord ID.
     *
     * @return null if nobody is signed in
     */
    public static String avatarUrl(java.security.Principal principal) {
        if (principal instanceof org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken token
                && token.getPrincipal().getAttribute("id") instanceof String rawDiscordId
                && rawDiscordId.matches("[0-9]{1,19}")) {
            Object avatar = token.getPrincipal().getAttribute("avatar");
            return DiscordUser.buildAvatarUrl(rawDiscordId,
                    avatar instanceof String hash && hash.matches("[A-Za-z0-9_]{1,64}") ? hash : null);
        }
        return null;
    }

    /**
     * Creates the account on its first login and brings name and last login up to date on
     * every later one.
     *
     * @return the account as it is stored now
     */
    public DiscordUser recordLogin(String rawDiscordId, String username) {
        // Hash the Discord ID — raw ID is never persisted
        String hashedId = discordIdHasher.hash(rawDiscordId);
        String storedName = username != null && username.length() > MAX_USERNAME_LENGTH
                ? username.substring(0, MAX_USERNAME_LENGTH) : username;

        LocalDateTime now = LocalDateTime.now();
        boolean[] firstLogin = {false};

        DiscordUser saved = new TransactionTemplate(transactionManager).execute(tx -> {
            // Upsert: find existing or create new — single save() call either way
            DiscordUser user = discordUserRepository.findWritableByDiscordId(hashedId)
                    .map(existing -> {
                        existing.setUsername(storedName);
                        existing.setAvatarUrl(null);
                        existing.setLastLoginAt(now);
                        return existing;
                    })
                    .orElseGet(() -> {
                        log.info("New Discord user registered");
                        return DiscordUser.builder()
                                .discordId(hashedId)
                                .username(storedName)
                                .createdAt(now)
                                .lastLoginAt(now)
                                .build();
                    });

            // Read before saving: an IDENTITY id is assigned during save(), so afterwards
            // a first-time user is indistinguishable from a returning one.
            firstLogin[0] = user.getId() == null;
            return discordUserRepository.save(user);
        });

        userCache.put(hashedId, saved);
        // "new" vs "returning" only — the dimension says something useful about
        // growth without recording which account signed in.
        analyticsService.record(AnalyticsEventType.LOGIN, firstLogin[0] ? "new" : "returning");
        log.info("Discord user logged in");
        return saved;
    }

    /** Width of discord_users.username. Discord's own limit is 32. */
    private static final int MAX_USERNAME_LENGTH = 100;

    /**
     * Find a Discord user by their HASHED Discord ID.
     */
    @Transactional(readOnly = true)
    public Optional<DiscordUser> findByHashedDiscordId(String hashedDiscordId) {
        DiscordUser cached = userCache.getIfPresent(hashedDiscordId);
        if (cached != null) {
            return Optional.of(cached);
        }
        Optional<DiscordUser> user = discordUserRepository.findByDiscordId(hashedDiscordId);
        user.ifPresent(u -> userCache.put(hashedDiscordId, u));
        return user;
    }

    /**
     * Find a Discord user by raw Discord ID (hashes it first).
     */
    @Transactional(readOnly = true)
    public Optional<DiscordUser> findByDiscordId(String rawDiscordId) {
        return findByHashedDiscordId(discordIdHasher.hash(rawDiscordId));
    }

    /**
     * Delete a Discord account by raw Discord ID (hashes it first).
     */
    @Transactional
    public void deleteAccount(String rawDiscordId) {
        String hashedId = discordIdHasher.hash(rawDiscordId);
        discordUserRepository.findByDiscordId(hashedId).ifPresent(user -> {
            discordUserRepository.delete(user);
            userCache.invalidate(hashedId);
            log.info("Discord account deleted");
        });
    }

    /** Deletes accounts without a login for 12 months, as the privacy policy promises. */
    @Transactional
    public void deleteInactiveAccounts() {
        int removed = discordUserRepository.deleteByLastLoginAtBefore(LocalDateTime.now().minusMonths(12));
        if (removed > 0) {
            log.info("Deleted {} Discord accounts without a login for 12 months", removed);
        }
    }

    /**
     * Extract raw Discord ID from the current OAuth2 principal.
     */
    public static String getDiscordId(java.security.Principal principal) {
        if (principal instanceof OAuth2AuthenticationToken token) {
            return token.getPrincipal().getAttribute("id");
        }
        return null;
    }
}
