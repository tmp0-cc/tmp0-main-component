package cc.tmp0.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

/**
 * Programmatic Discord OAuth2 ClientRegistrationRepository.
 *
 * <p>Only registered when both {@code app.discord.client-id} (env:
 * {@code DISCORD_CLIENT_ID}) and {@code app.discord.client-secret} (env:
 * {@code DISCORD_CLIENT_SECRET}) are non-empty. This avoids Spring Boot's
 * auto-configured {@code OAuth2ClientProperties} validator failing the boot
 * when Discord login is not configured — keeping the rest of the application
 * (uploads, paste, transfer) usable without Discord credentials.
 *
 * <p>{@code @ConditionalOnProperty} is intentionally NOT used here because
 * application.yml resolves the placeholder to an empty string when the env
 * var is unset, which would still match the condition and cause the bean to
 * fail at build time with {@code Assert.hasText("clientId cannot be empty")}.
 */
@Configuration
@ConditionalOnExpression("'${app.discord.client-id:}' != '' and '${app.discord.client-secret:}' != ''")
public class DiscordOAuth2Config {

    @Bean
    public ClientRegistrationRepository clientRegistrationRepository(
            @Value("${app.discord.client-id}") String clientId,
            @Value("${app.discord.client-secret:}") String clientSecret) {
        ClientRegistration discord = ClientRegistration.withRegistrationId("discord")
                .clientId(clientId)
                .clientSecret(clientSecret)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/discord")
                .scope("identify")
                .authorizationUri("https://discord.com/api/oauth2/authorize")
                .tokenUri("https://discord.com/api/oauth2/token")
                .userInfoUri("https://discord.com/api/users/@me")
                .userNameAttributeName("id")
                .clientName("Discord")
                .build();
        return new InMemoryClientRegistrationRepository(discord);
    }
}
