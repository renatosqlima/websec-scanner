package com.websecscanner.scan;

import com.rabbitmq.client.Channel;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.amqp.support.AmqpHeaders;
import org.springframework.context.annotation.Profile;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.stereotype.Component;

/**
 * Consumes scan.requested with manual ack and prefetch 1 (one scan per worker). A failed attempt
 * is requeued; after {@link ScanWorker#MAX_ATTEMPTS} the scan becomes FAILED and the message is
 * rejected without requeue, which routes it to scan.requested.dlq.
 */
@Component
@Profile("worker")
class ScanRequestListener {

    private static final Logger log = LoggerFactory.getLogger(ScanRequestListener.class);

    private final ScanWorker worker;

    ScanRequestListener(ScanWorker worker) {
        this.worker = worker;
    }

    @RabbitListener(queues = ScanQueues.SCAN_REQUESTED)
    void onMessage(ScanRequestedMessage message, Channel channel,
            @Header(AmqpHeaders.DELIVERY_TAG) long tag,
            @Header(name = AmqpHeaders.REDELIVERED, required = false) Boolean redelivered) throws IOException {
        if (message == null || message.scanId() == null) {
            channel.basicReject(tag, false);
            return;
        }
        try {
            if (worker.process(message.scanId(), Boolean.TRUE.equals(redelivered), message.sealedCredentials()) == ScanWorker.Result.GAVE_UP) {
                channel.basicReject(tag, false);
            } else {
                channel.basicAck(tag, false);
            }
        } catch (RuntimeException e) {
            log.warn("Scan {} attempt failed: {}", message.scanId(), e.getClass().getSimpleName());
            if (worker.registerFailure(message.scanId())) {
                channel.basicReject(tag, false);
            } else {
                channel.basicNack(tag, false, true);
            }
        }
    }
}
