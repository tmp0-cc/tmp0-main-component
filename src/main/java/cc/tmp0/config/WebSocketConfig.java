package cc.tmp0.config;

import cc.tmp0.service.TransferSignalingHandler;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.socket.config.annotation.EnableWebSocket;
import org.springframework.web.socket.config.annotation.WebSocketConfigurer;
import org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry;

import java.util.LinkedHashSet;
import java.util.Set;

@Configuration
@EnableWebSocket
@RequiredArgsConstructor
public class WebSocketConfig implements WebSocketConfigurer {

    private final TransferSignalingHandler signalingHandler;

    /** The public address of the site; pages served from it may open the signalling socket. */
    @Value("${app.blog.site-url:https://tmp0.cc}")
    private String siteUrl;

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        Set<String> origins = new LinkedHashSet<>();
        origins.add("https://tmp0.cc");
        String configured = siteUrl == null ? "" : siteUrl.strip();
        while (configured.endsWith("/")) {
            configured = configured.substring(0, configured.length() - 1);
        }
        if (!configured.isEmpty()) {
            origins.add(configured);
        }
        registry.addHandler(signalingHandler, "/ws/transfer")
                .addInterceptors(new ClientIpHandshakeInterceptor())
                .setAllowedOrigins(origins.toArray(String[]::new));
    }
}
