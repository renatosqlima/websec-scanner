package com.websecscanner.scan;

import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;

/** Publishes to the queue only after the scan row is committed, so the worker always finds it. */
@Component
@Profile("api")
class ScanRequestPublisher {

    private final RabbitTemplate rabbitTemplate;

    ScanRequestPublisher(RabbitTemplate rabbitTemplate) {
        this.rabbitTemplate = rabbitTemplate;
    }

    @TransactionalEventListener
    void onScanRequested(ScanRequestedMessage message) {
        rabbitTemplate.convertAndSend("", ScanQueues.SCAN_REQUESTED, message);
    }
}
