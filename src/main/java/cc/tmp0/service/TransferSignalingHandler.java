package cc.tmp0.service;

import cc.tmp0.analytics.AnalyticsEventType;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.util.WebSocketUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.adapter.NativeWebSocketSession;
import org.springframework.web.socket.handler.TextWebSocketHandler;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * WebSocket signaling handler for WebRTC P2P file transfers.
 * Manages ephemeral rooms where two peers exchange SDP/ICE messages.
 * No file data passes through the server - only signaling metadata.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class TransferSignalingHandler extends TextWebSocketHandler {

    private final RateLimiterService rateLimiterService;
    private final AnalyticsService analyticsService;

    private static final int ROOM_ID_LENGTH = 8;
    private static final long ROOM_TIMEOUT_MS = 600_000; // 10 minutes
    /**
     * A room lives ten minutes at most, so a socket that has been silent for longer serves
     * nobody. Without this an idle socket that never created or joined a room stayed open for
     * good, and each one holds a connection of the container.
     */
    private static final long IDLE_TIMEOUT_MS = 900_000; // 15 minutes
    private static final int MAX_ROOMS = 5000;
    private static final int MAX_MESSAGE_SIZE = 65536; // 64KB max signaling message
    private static final String CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";

    private final SecureRandom random = new SecureRandom();
    private final Map<String, Room> rooms = new ConcurrentHashMap<>();
    private final Map<String, String> sessionToRoom = new ConcurrentHashMap<>();
    private final Map<String, String> sessionToIp = new ConcurrentHashMap<>();

    @Override
    public void afterConnectionEstablished(WebSocketSession session) throws IOException {
        session.setTextMessageSizeLimit(MAX_MESSAGE_SIZE);
        if (session instanceof NativeWebSocketSession nativeSession) {
            jakarta.websocket.Session container = nativeSession.getNativeSession(jakarta.websocket.Session.class);
            if (container != null) {
                container.setMaxIdleTimeout(IDLE_TIMEOUT_MS);
            }
        }

        // Extract raw IP for rate limiting, then store only the hash (zero-knowledge)
        String rawIp = WebSocketUtils.getClientIp(session);
        sessionToIp.put(session.getId(), rateLimiterService.hashIp(rawIp));

        // Rate limit connections
        if (!rateLimiterService.isTransferAllowed(rawIp)) {
            WebSocketUtils.sendMessage(session,"ERROR:Rate limited, try again later");
            session.close(CloseStatus.POLICY_VIOLATION);
        }
    }

    @Override
    protected void handleTextMessage(WebSocketSession session, TextMessage message) throws IOException {
        String payload = message.getPayload();
        if (payload.length() > MAX_MESSAGE_SIZE) {
            session.close(CloseStatus.TOO_BIG_TO_PROCESS);
            return;
        }

        // Simple protocol: "TYPE:data" or "TYPE"
        int colonIndex = payload.indexOf(':');
        String type = colonIndex > 0 ? payload.substring(0, colonIndex) : payload;
        String data = colonIndex > 0 ? payload.substring(colonIndex + 1) : "";

        switch (type) {
            case "CREATE" -> handleCreate(session);
            case "JOIN" -> handleJoin(session, data);
            case "SIGNAL" -> handleSignal(session, data);
            case "CLOSE" -> handleCloseRoom(session);
            default -> WebSocketUtils.sendMessage(session,"ERROR:Unknown command");
        }
    }

    @Override
    public void afterConnectionClosed(WebSocketSession session, CloseStatus status) {
        sessionToIp.remove(session.getId());
        String roomId = sessionToRoom.remove(session.getId());
        if (roomId != null) {
            Room room = rooms.get(roomId);
            if (room != null) {
                notifyPeerDisconnected(session, room);
                // Remove room if both peers are gone
                if (room.isEmpty(session)) {
                    rooms.remove(roomId);
                    recordRoomEnded(room);
                }
            }
        }
    }

    private void handleCreate(WebSocketSession session) throws IOException {
        // Limit total rooms
        if (rooms.size() >= MAX_ROOMS) {
            WebSocketUtils.sendMessage(session,"ERROR:Server busy, try again later");
            return;
        }

        // Check if session is already in a room
        if (sessionToRoom.containsKey(session.getId())) {
            WebSocketUtils.sendMessage(session,"ERROR:Already in a room");
            return;
        }

        String roomId = generateRoomId();
        Room room = new Room(roomId, session);
        rooms.put(roomId, room);
        sessionToRoom.put(session.getId(), roomId);

        analyticsService.record(AnalyticsEventType.TRANSFER_ROOM_CREATED);

        WebSocketUtils.sendMessage(session,"CREATED:" + roomId);
        log.debug("Room {} created", roomId);
    }

    private void handleJoin(WebSocketSession session, String roomId) throws IOException {
        if (roomId.isEmpty() || roomId.length() != ROOM_ID_LENGTH) {
            WebSocketUtils.sendMessage(session,"ERROR:Invalid room ID");
            return;
        }

        if (sessionToRoom.containsKey(session.getId())) {
            WebSocketUtils.sendMessage(session,"ERROR:Already in a room");
            return;
        }

        Room room = rooms.get(roomId);
        if (room == null) {
            WebSocketUtils.sendMessage(session,"ERROR:Room not found");
            return;
        }

        // Claimed atomically: of two joins arriving together only one gets the seat. The second
        // used to replace the first as peer, leaving it in a room that no longer knew it.
        if (!room.tryJoin(session)) {
            WebSocketUtils.sendMessage(session,"ERROR:Room is full");
            return;
        }
        sessionToRoom.put(session.getId(), roomId);
        analyticsService.record(AnalyticsEventType.TRANSFER_PEER_JOINED);

        // Notify both peers
        WebSocketUtils.sendMessage(session,"JOINED:" + roomId);
        WebSocketUtils.sendMessage(room.getHost(),"PEER_JOINED");

        log.debug("Peer joined room {}", roomId);
    }

    private void handleSignal(WebSocketSession session, String data) throws IOException {
        String roomId = sessionToRoom.get(session.getId());
        if (roomId == null) {
            WebSocketUtils.sendMessage(session,"ERROR:Not in a room");
            return;
        }

        Room room = rooms.get(roomId);
        if (room == null) {
            WebSocketUtils.sendMessage(session,"ERROR:Room not found");
            return;
        }

        // Forward signaling data to the other peer
        WebSocketSession other = room.getOther(session);
        if (other != null && other.isOpen()) {
            WebSocketUtils.sendMessage(other,"SIGNAL:" + data);
        }
    }

    private void handleCloseRoom(WebSocketSession session) throws IOException {
        String roomId = sessionToRoom.remove(session.getId());
        if (roomId != null) {
            Room room = rooms.remove(roomId);
            if (room != null) {
                notifyPeerDisconnected(session, room);
                recordRoomEnded(room);
            }
        }
        WebSocketUtils.sendMessage(session,"CLOSED");
    }

    private void notifyPeerDisconnected(WebSocketSession disconnected, Room room) {
        WebSocketSession other = room.getOther(disconnected);
        if (other != null && other.isOpen()) {
            try {
                WebSocketUtils.sendMessage(other,"PEER_LEFT");
            } catch (IOException ignored) {
            }
        }
    }

    private String generateRoomId() {
        String id;
        do {
            StringBuilder sb = new StringBuilder(ROOM_ID_LENGTH);
            for (int i = 0; i < ROOM_ID_LENGTH; i++) {
                sb.append(CHARS.charAt(random.nextInt(CHARS.length())));
            }
            id = sb.toString();
        } while (rooms.containsKey(id));
        return id;
    }

    /**
     * Cleanup expired rooms every minute.
     */
    @Scheduled(fixedRate = 60000)
    public void cleanupExpiredRooms() {
        long now = System.currentTimeMillis();
        rooms.entrySet().removeIf(entry -> {
            Room room = entry.getValue();
            if (now - room.getCreatedAt() > ROOM_TIMEOUT_MS) {
                // Clean up session mappings for both host and peer
                cleanupSessionMappings(room.getHost());
                cleanupSessionMappings(room.getPeer());
                // Close sessions
                closeQuietly(room.getHost());
                closeQuietly(room.getPeer());
                recordRoomEnded(room);
                log.debug("Room {} expired", entry.getKey());
                return true;
            }
            return false;
        });
    }

    private void cleanupSessionMappings(WebSocketSession session) {
        if (session != null) {
            sessionToRoom.remove(session.getId());
            sessionToIp.remove(session.getId());
        }
    }

    /**
     * One event per room that ends, whichever way it ended. Rooms terminate on an
     * explicit CLOSE, on the last peer disconnecting, and on the timeout sweep, so
     * the distinction between a transfer that found its second peer and one that
     * never did is drawn here rather than at each of those three call sites.
     *
     * <p>Guarded against double counting: a room reached by two paths (a CLOSE that
     * races the disconnect handler) reports only the first.
     */
    private void recordRoomEnded(Room room) {
        if (!room.markEnded()) {
            return;
        }
        analyticsService.record(room.wasPaired()
                ? AnalyticsEventType.TRANSFER_COMPLETED
                : AnalyticsEventType.TRANSFER_ABANDONED);
    }

    /** Rooms currently open. In-memory only — signalling state is never persisted. */
    public int activeRoomCount() {
        return rooms.size();
    }

    /** Open rooms that already have both peers connected. */
    public long pairedRoomCount() {
        return rooms.values().stream().filter(Room::wasPaired).count();
    }

    private void closeQuietly(WebSocketSession session) {
        if (session != null && session.isOpen()) {
            try {
                session.close(CloseStatus.GOING_AWAY);
            } catch (IOException ignored) {
            }
        }
    }

    /**
     * Ephemeral room linking exactly two peers.
     */
    private static class Room {
        private final String id;
        private final WebSocketSession host;
        private volatile WebSocketSession peer;
        private final long createdAt;
        /** Set once a second peer joins; survives that peer leaving again, so the
         *  end-of-room event can tell a completed transfer from an abandoned one. */
        private volatile boolean paired;
        private final java.util.concurrent.atomic.AtomicBoolean ended =
                new java.util.concurrent.atomic.AtomicBoolean();

        Room(String id, WebSocketSession host) {
            this.id = id;
            this.host = host;
            this.createdAt = System.currentTimeMillis();
        }

        String getId() { return id; }
        WebSocketSession getHost() { return host; }
        WebSocketSession getPeer() { return peer; }
        long getCreatedAt() { return createdAt; }

        synchronized boolean tryJoin(WebSocketSession joining) {
            if (peer != null) {
                return false;
            }
            peer = joining;
            paired = true;
            return true;
        }

        boolean wasPaired() { return paired; }

        /** True exactly once, for the first caller to end this room. */
        boolean markEnded() { return ended.compareAndSet(false, true); }

        boolean isFull() { return peer != null; }

        boolean isEmpty(WebSocketSession leaving) {
            if (leaving == host) return peer == null || !peer.isOpen();
            if (leaving == peer) return !host.isOpen();
            return false;
        }

        WebSocketSession getOther(WebSocketSession session) {
            if (session == host) return peer;
            if (session == peer) return host;
            return null;
        }
    }
}
