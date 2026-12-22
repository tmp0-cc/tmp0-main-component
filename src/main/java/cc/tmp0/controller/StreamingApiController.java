package cc.tmp0.controller;

import cc.tmp0.dto.FileInfoResponse;
import cc.tmp0.event.FileDeletedEvent;
import cc.tmp0.event.FileDownloadedEvent;
import cc.tmp0.security.RateLimiterService;
import cc.tmp0.service.FileStorageService;
import cc.tmp0.util.IpUtils;
import cc.tmp0.util.SecureTokenUtil;
import jakarta.annotation.PreDestroy;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Streaming API Controller
 *
 * Provides:
 * - Server-Sent Events (SSE) for real-time file status updates
 * - Upload progress events
 * - Download notifications
 * - File expiration warnings
 */
@RestController
@RequestMapping("/api/v2")
@RequiredArgsConstructor
@Slf4j
public class StreamingApiController {

    private final FileStorageService fileStorageService;
    private final RateLimiterService rateLimiterService;

    // Track active SSE connections per file (synchronizedList is cheaper than COWAL for write-heavy patterns)
    private final Map<String, List<SseEmitter>> fileSubscribers = new ConcurrentHashMap<>();

    /**
     * An event stream holds a connection of the container for up to half an hour. The rate
     * limit alone allowed one client 30 new streams a minute, 900 at a time, and a handful of
     * clients could occupy every connection the server has. So open streams are counted,
     * per client and in total.
     */
    private static final int MAX_STREAMS_PER_CLIENT = 5;
    private static final int MAX_STREAMS = 2_000;

    private final AtomicInteger openStreams = new AtomicInteger();
    private final ConcurrentHashMap<String, AtomicInteger> streamsPerClient = new ConcurrentHashMap<>();

    /** @return false if the client or the server already has as many streams open as allowed */
    private boolean acquireStream(String client) {
        if (openStreams.incrementAndGet() > MAX_STREAMS) {
            openStreams.decrementAndGet();
            return false;
        }
        boolean[] admitted = {false};
        streamsPerClient.compute(client, (key, open) -> {
            if (open == null) {
                admitted[0] = true;
                return new AtomicInteger(1);
            }
            if (open.get() < MAX_STREAMS_PER_CLIENT) {
                open.incrementAndGet();
                admitted[0] = true;
            }
            return open;
        });
        if (!admitted[0]) {
            openStreams.decrementAndGet();
        }
        return admitted[0];
    }

    private void releaseStream(String client) {
        openStreams.decrementAndGet();
        streamsPerClient.computeIfPresent(client, (key, open) -> open.decrementAndGet() <= 0 ? null : open);
    }

    private static SseEmitter refused(SseEmitter emitter, String message) {
        try {
            emitter.send(SseEmitter.event().name("error").data(Map.of("error", message)));
            emitter.complete();
        } catch (IOException e) {
            emitter.completeWithError(e);
        }
        return emitter;
    }

    // Scheduler for periodic status checks (2 platform threads is fine — work is dispatched quickly)
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(2,
            Thread.ofPlatform().name("sse-scheduler-", 0).daemon(true).factory());

    @PreDestroy
    public void shutdown() {
        scheduler.shutdownNow();
        log.debug("StreamingApiController scheduler shut down");
    }

    /**
     * Subscribe to file events via Server-Sent Events.
     *
     * GET /api/v2/events/{fileId}
     *
     * Events:
     * - status: File status updates (available, downloaded, expired)
     * - download: Download event occurred
     * - expiring: File will expire soon
     * - deleted: File was deleted
     */
    @GetMapping(value = "/events/{fileId}", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter subscribeToFileEvents(@PathVariable String fileId, HttpServletRequest request) {
        // 30 minute timeout
        SseEmitter emitter = new SseEmitter(30 * 60 * 1000L);

        // Rate limit SSE connections to prevent resource exhaustion
        String clientIp = IpUtils.getClientIp(request);
        if (!rateLimiterService.isFileInfoAllowed(clientIp)) {
            return refused(emitter, "Too many requests. Please wait.");
        }

        // Verify file exists
        FileInfoResponse info = SecureTokenUtil.isValidAlphanumericId(fileId, 12)
                ? fileStorageService.getFileInfo(fileId) : null;
        if (info == null || !info.isAvailable()) {
            return refused(emitter, "File not found or unavailable");
        }

        String client = rateLimiterService.hashIp(clientIp);
        if (!acquireStream(client)) {
            return refused(emitter, "Too many open event streams. Close one and try again.");
        }
        // Whichever of completion, timeout and error comes first gives the slot back, once
        AtomicBoolean released = new AtomicBoolean();
        Runnable release = () -> {
            if (released.compareAndSet(false, true)) {
                releaseStream(client);
            }
        };

        // Add to subscribers. Inside compute, like the removal: added after the lookup, an
        // emitter could land in a list that the last unsubscribe had just taken out of the map
        fileSubscribers.compute(fileId, (id, subscribers) -> {
            List<SseEmitter> list = subscribers != null ? subscribers : Collections.synchronizedList(new ArrayList<>());
            list.add(emitter);
            return list;
        });

        // Send initial status.
        // LinkedHashMap, not Map.of: maxDownloads and expiresAt are nullable and
        // Map.of rejects null values with a NullPointerException.
        Map<String, Object> connected = new LinkedHashMap<>();
        connected.put("fileId", fileId);
        connected.put("status", "connected");
        connected.put("downloadCount", info.getDownloadCount());
        connected.put("maxDownloads", info.getMaxDownloads());
        connected.put("expiresAt", info.getExpiresAt() != null ? info.getExpiresAt().toString() : null);
        try {
            emitter.send(SseEmitter.event().name("connected").data(connected));
        } catch (IOException e) {
            log.warn("Failed to send initial status for file {}", fileId);
        }

        // Set up periodic status checks. Each one also writes a comment line to the stream:
        // only a write finds out that the other end is gone. Without it a stream whose
        // connection had been cut (a proxy does that to anything silent for a minute) kept
        // its slot until the half-hour timeout, and a client that reconnected a few times
        // had used up its five and was locked out.
        ScheduledFuture<?> statusChecker = scheduler.scheduleAtFixedRate(() -> {
            try {
                emitter.send(SseEmitter.event().comment("keepalive"));
            } catch (IOException | IllegalStateException e) {
                emitter.completeWithError(e);
                return;
            }
            try {
                FileInfoResponse currentInfo = fileStorageService.getFileInfo(fileId);
                if (!currentInfo.isAvailable()) {
                    String reason = currentInfo.getMessage();
                    emitter.send(SseEmitter.event()
                            .name("unavailable")
                            .data(Map.of("reason", reason != null ? reason : "unavailable")));
                    emitter.complete();
                } else {
                    // Check if expiring soon (within 1 hour)
                    if (currentInfo.getExpiresAt() != null) {
                        long minutesUntilExpiry = java.time.Duration.between(
                                java.time.LocalDateTime.now(),
                                currentInfo.getExpiresAt()
                        ).toMinutes();

                        if (minutesUntilExpiry <= 60 && minutesUntilExpiry > 0) {
                            emitter.send(SseEmitter.event()
                                    .name("expiring")
                                    .data(Map.of("minutesRemaining", minutesUntilExpiry)));
                        }
                    }
                }
            } catch (Exception e) {
                // Ignore - client may have disconnected
            }
        }, 30, 30, TimeUnit.SECONDS);

        // Cleanup on completion/error
        emitter.onCompletion(() -> {
            statusChecker.cancel(true);
            removeSubscriber(fileId, emitter);
            release.run();
            log.debug("SSE connection completed for file {}", fileId);
        });

        emitter.onTimeout(() -> {
            statusChecker.cancel(true);
            removeSubscriber(fileId, emitter);
            release.run();
            log.debug("SSE connection timed out for file {}", fileId);
        });

        emitter.onError(e -> {
            statusChecker.cancel(true);
            removeSubscriber(fileId, emitter);
            release.run();
            log.debug("SSE connection error for file {}: {}", fileId, e.getMessage());
        });

        log.debug("SSE subscription created for file {}", fileId);
        return emitter;
    }

    /**
     * Notify subscribers of a file event.
     * Called internally when file events occur.
     */
    public void notifyFileEvent(String fileId, String eventName, Map<String, Object> data) {
        List<SseEmitter> subscribers = fileSubscribers.get(fileId);
        if (subscribers == null || subscribers.isEmpty()) {
            return;
        }

        // Snapshot via toArray to avoid ConcurrentModificationException — no intermediate list allocation
        Object[] snapshot;
        synchronized (subscribers) {
            snapshot = subscribers.toArray();
        }
        for (Object obj : snapshot) {
            SseEmitter emitter = (SseEmitter) obj;
            try {
                emitter.send(SseEmitter.event()
                        .name(eventName)
                        .data(data));
            } catch (Exception e) {
                // Drop the dead emitter and the map entry with it once the last one goes
                removeSubscriber(fileId, emitter);
            }
        }
    }

    /**
     * Pushes the new download count to subscribers, plus a "maxReached" event
     * when the file has just hit its download limit.
     */
    @EventListener
    public void onFileDownloaded(FileDownloadedEvent event) {
        Integer maxDownloads = event.maxDownloads();
        notifyFileEvent(event.fileId(), "download", Map.of(
                "downloadCount", event.downloadCount(),
                "maxDownloads", maxDownloads != null ? maxDownloads : -1,
                "timestamp", System.currentTimeMillis()
        ));

        if (maxDownloads != null && event.downloadCount() >= maxDownloads) {
            notifyFileEvent(event.fileId(), "maxReached", Map.of(
                    "message", "Maximum download limit reached"
            ));
        }
    }

    /**
     * Tells subscribers the file is gone and closes their streams.
     */
    @EventListener
    public void onFileDeleted(FileDeletedEvent event) {
        String fileId = event.fileId();
        notifyFileEvent(fileId, "deleted", Map.of(
                "reason", event.reason(),
                "timestamp", System.currentTimeMillis()
        ));

        // Complete all emitters for this file
        List<SseEmitter> subscribers = fileSubscribers.remove(fileId);
        if (subscribers != null) {
            // Snapshot under the list monitor — a concurrent subscribe may still be
            // adding to this list even though it is already detached from the map
            Object[] snapshot;
            synchronized (subscribers) {
                snapshot = subscribers.toArray();
            }
            for (Object obj : snapshot) {
                try {
                    ((SseEmitter) obj).complete();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * Get streaming API status.
     */
    @GetMapping("/stream/status")
    public ResponseEntity<Map<String, Object>> getStreamStatus(HttpServletRequest request) {
        String clientIp = IpUtils.getClientIp(request);
        if (!rateLimiterService.allowApiRequest(clientIp)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("error", "Too many requests. Please wait."));
        }

        int totalConnections = 0;
        for (List<SseEmitter> list : fileSubscribers.values()) {
            totalConnections += list.size();
        }

        return ResponseEntity.ok(Map.of(
                "activeConnections", totalConnections,
                "trackedFiles", fileSubscribers.size(),
                "status", "operational"
        ));
    }

    /**
     * Remove a subscriber atomically to prevent race condition where a new emitter
     * could be added between isEmpty() check and remove().
     */
    private void removeSubscriber(String fileId, SseEmitter emitter) {
        fileSubscribers.computeIfPresent(fileId, (key, subscribers) -> {
            subscribers.remove(emitter);
            return subscribers.isEmpty() ? null : subscribers;
        });
    }
}
