package cc.tmp0.config;

import cc.tmp0.service.DiscordOAuthService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

@Configuration
@EnableWebSecurity
@Slf4j
public class SecurityConfig {

    // Lazy: only resolved when Discord OAuth is actually configured
    private final DiscordOAuthService discordOAuthService;
    private final boolean discordEnabled;

    public SecurityConfig(
            @Lazy DiscordOAuthService discordOAuthService,
            @Value("${app.discord.client-id:}") String discordClientId,
            @Value("${app.discord.client-secret:}") String discordClientSecret) {
        this.discordOAuthService = discordOAuthService;
        boolean idSet = discordClientId != null && !discordClientId.isEmpty();
        boolean secretSet = discordClientSecret != null && !discordClientSecret.isEmpty();
        this.discordEnabled = idSet && secretSet;

        if (this.discordEnabled) {
            log.info("Discord OAuth2 login: ENABLED (client-id starts with '{}...')",
                    discordClientId.substring(0, Math.min(4, discordClientId.length())));
        } else if (idSet ^ secretSet) {
            log.warn("Discord OAuth2 login: DISABLED — only one of DISCORD_CLIENT_ID / DISCORD_CLIENT_SECRET is set. Both are required.");
        } else {
            log.info("Discord OAuth2 login: DISABLED (set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET to enable).");
        }
    }

    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .csrf(csrf -> csrf.disable())
            .httpBasic(basic -> basic.disable())
            .formLogin(form -> form.disable())
            .headers(headers -> headers.disable());

        if (discordEnabled) {
            http.oauth2Login(oauth2 -> oauth2
                .loginPage("/login/discord")
                .defaultSuccessUrl("/dashboard", true)
                .failureUrl("/?loginError=true")
                .userInfoEndpoint(userInfo -> userInfo.userService(discordOAuthService))
            )
            .logout(logout -> logout
                // POST only. With Spring's CSRF support off, a GET signed the visitor out too,
                // so any page could do it with an image tag; a POST from another site is
                // stopped by CrossSiteRequestFilter.
                .logoutRequestMatcher(PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/logout"))
                .logoutSuccessUrl("/")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID")
            );
        }

        return http.build();
    }
}
