package com.websecscanner.scan;

import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.AmqpException;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Sends progress snapshots to the {@code scan.progress} exchange. Best effort: the page also polls,
 * so a broker hiccup must never fail a scan.
 */
@Component
@Profile("worker")
public class ScanProgressPublisher {

    private static final Logger log = LoggerFactory.getLogger(ScanProgressPublisher.class);

    private final RabbitTemplate rabbitTemplate;

    public ScanProgressPublisher(RabbitTemplate rabbitTemplate) {
        this.rabbitTemplate = rabbitTemplate;
    }

    public void publish(UUID scanId, ScanStatus status, List<ModuleProgress> modules) {
        try {
            rabbitTemplate.convertAndSend(ScanQueues.SCAN_PROGRESS_EXCHANGE, "",
                    new ScanProgressMessage(scanId, status, modules));
        } catch (AmqpException e) {
            log.warn("Could not publish progress of scan {}: {}", scanId, e.getClass().getSimpleName());
        }
    }
}
