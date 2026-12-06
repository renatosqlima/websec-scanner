package com.websecscanner.scan;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.amqp.core.AcknowledgeMode;
import org.springframework.amqp.rabbit.annotation.Exchange;
import org.springframework.amqp.rabbit.annotation.Queue;
import org.springframework.amqp.rabbit.annotation.QueueBinding;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.amqp.rabbit.config.SimpleRabbitListenerContainerFactory;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

/**
 * Pushes scan progress to browsers over SSE. Every api instance binds its own temporary queue to the
 * {@code scan.progress} fanout exchange, so each one sees every snapshot; the last snapshot of each
 * scan is kept for an hour so a page that connects mid-scan starts from the current state.
 * Connections are capped (per scan and in total) so open streams cannot exhaust the server.
 */
@Component
@Profile("api")
public class ScanProgressHub {

    static final Duration STREAM_TIMEOUT = Duration.ofMinutes(35);
    static final int MAX_STREAMS = 500;
    static final int MAX_STREAMS_PER_SCAN = 10;

    private final Cache<UUID, ScanProgressMessage> latest = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofHours(1))
            .maximumSize(10_000)
            .build();
    private final Map<UUID, Set<SseEmitter>> streams = new ConcurrentHashMap<>();
    private final AtomicInteger open = new AtomicInteger();

    /** Opens a stream for a scan the caller may see (checked by the controller). */
    public SseEmitter subscribe(ScanResponse scan) {
        ScanProgressMessage current = latest.getIfPresent(scan.id());
        if (current == null || current.status() != scan.status()) {
            // The database is the truth for the status; module states only come from the worker.
            current = new ScanProgressMessage(scan.id(), scan.status(),
                    current == null ? List.of() : current.modules());
        }
        SseEmitter emitter = new SseEmitter(STREAM_TIMEOUT.toMillis());
        if (current.status().isFinished()) {
            send(emitter, current);
            emitter.complete();
            return emitter;
        }
        Set<SseEmitter> forScan = streams.computeIfAbsent(scan.id(), id -> new CopyOnWriteArraySet<>());
        if (forScan.size() >= MAX_STREAMS_PER_SCAN) {
            throw new TooManyStreamsException();
        }
        if (open.incrementAndGet() > MAX_STREAMS) {
            open.decrementAndGet();
            throw new TooManyStreamsException();
        }
        forScan.add(emitter);
        Runnable remove = () -> {
            if (forScan.remove(emitter)) {
                open.decrementAndGet();
            }
        };
        emitter.onCompletion(remove);
        emitter.onTimeout(remove);
        emitter.onError(e -> remove.run());
        send(emitter, current);
        return emitter;
    }

    @RabbitListener(containerFactory = "progressListenerFactory", bindings = @QueueBinding(
            value = @Queue(durable = "false", exclusive = "true", autoDelete = "true"),
            exchange = @Exchange(value = ScanQueues.SCAN_PROGRESS_EXCHANGE, type = "fanout", durable = "false")))
    void onProgress(ScanProgressMessage message) {
        latest.put(message.scanId(), message);
        Set<SseEmitter> forScan = streams.get(message.scanId());
        if (forScan == null) {
            return;
        }
        for (SseEmitter emitter : forScan) {
            send(emitter, message);
            if (message.status().isFinished()) {
                emitter.complete();
            }
        }
    }

    /** A comment every 20 s keeps proxies (Nginx reads time out after 60 s) from closing quiet streams. */
    @Scheduled(fixedRate = 20_000)
    void heartbeat() {
        // Empty sets are dropped here rather than on disconnect, so a new stream never lands in a
        // set that was just removed from the map.
        streams.entrySet().removeIf(e -> e.getValue().isEmpty());
        streams.values().forEach(set -> set.forEach(emitter -> {
            try {
                emitter.send(SseEmitter.event().comment("ping"));
            } catch (IOException | IllegalStateException e) {
                emitter.completeWithError(e);
            }
        }));
    }

    /** The last snapshot received for a scan, if any. */
    java.util.Optional<ScanProgressMessage> latest(UUID scanId) {
        return java.util.Optional.ofNullable(latest.getIfPresent(scanId));
    }

    int openStreams() {
        return open.get();
    }

    private static void send(SseEmitter emitter, ScanProgressMessage message) {
        try {
            emitter.send(SseEmitter.event().name("progress")
                    .data(new ScanProgressEvent(message.status(), message.modules()), MediaType.APPLICATION_JSON));
        } catch (IOException | IllegalStateException e) {
            // Client went away: the completion callbacks clean up.
            emitter.completeWithError(e);
        }
    }

    /** What the browser receives in each {@code progress} event. */
    public record ScanProgressEvent(ScanStatus status, List<ModuleProgress> modules) {
    }

    /** The api consumes progress with automatic acks, unlike the worker's manual-ack scan queue. */
    @Configuration(proxyBeanMethods = false)
    @Profile("api")
    static class ListenerConfig {

        @Bean
        SimpleRabbitListenerContainerFactory progressListenerFactory(ConnectionFactory connectionFactory,
                MessageConverter messageConverter) {
            SimpleRabbitListenerContainerFactory factory = new SimpleRabbitListenerContainerFactory();
            factory.setConnectionFactory(connectionFactory);
            factory.setMessageConverter(messageConverter);
            factory.setAcknowledgeMode(AcknowledgeMode.AUTO);
            factory.setDefaultRequeueRejected(false);
            factory.setPrefetchCount(50);
            return factory;
        }
    }
}
