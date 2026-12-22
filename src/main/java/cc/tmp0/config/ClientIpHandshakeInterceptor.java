package cc.tmp0.config;

import cc.tmp0.util.IpUtils;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;

import java.util.Map;

/**
 * Extracts the client IP during the WebSocket handshake and stores it in session attributes.
 * This is necessary because Tomcat 11 recycles the HttpServletRequest after the upgrade,
 * making handshake headers inaccessible in afterConnectionEstablished.
 *
 * <p>The address comes from {@link IpUtils}, like for every other request. This used to read
 * X-Forwarded-For on its own and believed it from anyone, so the limit on transfer
 * connections could be sidestepped by sending a different header value each time.
 */
public class ClientIpHandshakeInterceptor implements HandshakeInterceptor {

    public static final String CLIENT_IP_ATTR = "clientIp";

    @Override
    public boolean beforeHandshake(ServerHttpRequest request, ServerHttpResponse response,
                                   WebSocketHandler wsHandler, Map<String, Object> attributes) {
        String ip = null;

        if (request instanceof ServletServerHttpRequest servletRequest) {
            ip = IpUtils.getClientIp(servletRequest.getServletRequest());
        } else {
            var remoteAddress = request.getRemoteAddress();
            if (remoteAddress != null) {
                ip = IpUtils.clientKey(remoteAddress.getAddress().getHostAddress());
            }
        }

        attributes.put(CLIENT_IP_ATTR, ip != null ? ip : "unknown");
        return true;
    }

    @Override
    public void afterHandshake(ServerHttpRequest request, ServerHttpResponse response,
                               WebSocketHandler wsHandler, Exception exception) {
        // no-op
    }
}
