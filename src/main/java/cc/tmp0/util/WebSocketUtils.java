package cc.tmp0.util;

import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;

import java.io.IOException;
import java.net.InetSocketAddress;

/**
 * Shared WebSocket utilities used by TransferSignalingHandler.
 *
 * Centralizes two concerns previously duplicated across all three handlers:
 *
 * 1. Thread-safe message sending: Spring's TextWebSocketHandler does NOT
 *    synchronize sends internally. When multiple threads call
 *    session.sendMessage() concurrently (e.g., during broadcast), the
 *    underlying Tomcat endpoint throws IllegalStateException:
 *    "The remote endpoint was in state [TEXT_PARTIAL_WRITING]".
 *    All sends MUST be synchronized per-session.
 *
 * 2. Client IP extraction from handshake attributes, with fallback to
 *    remoteAddress.
 */
public final class WebSocketUtils {

    private WebSocketUtils() {}

    /**
     * Thread-safe message send. Synchronizes on the session object to prevent
     * concurrent writes from corrupting WebSocket frames.
     *
     * @throws IOException if the send fails
     */
    public static void sendMessage(WebSocketSession session, String message) throws IOException {
        if (session.isOpen()) {
            synchronized (session) {
                if (session.isOpen()) {
                    session.sendMessage(new TextMessage(message));
                }
            }
        }
    }

    /**
     * Extracts the client IP set during WebSocket handshake by
     * {@link cc.tmp0.config.ClientIpHandshakeInterceptor}.
     * Falls back to session.getRemoteAddress() if the attribute is missing.
     */
    public static String getClientIp(WebSocketSession session) {
        Object ip = session.getAttributes().get(
                cc.tmp0.config.ClientIpHandshakeInterceptor.CLIENT_IP_ATTR);
        if (ip instanceof String s && !s.isEmpty()) {
            return s;
        }
        InetSocketAddress remote = session.getRemoteAddress();
        return remote != null ? remote.getAddress().getHostAddress() : "unknown";
    }
}
