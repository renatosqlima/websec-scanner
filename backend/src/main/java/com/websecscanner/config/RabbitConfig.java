package com.websecscanner.config;

import com.websecscanner.scan.ScanQueues;
import org.springframework.amqp.core.Declarables;
import org.springframework.amqp.core.FanoutExchange;
import org.springframework.amqp.core.Queue;
import org.springframework.amqp.core.QueueBuilder;
import org.springframework.amqp.support.converter.JacksonJsonMessageConverter;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.amqp.core.AmqpAdmin;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Declares the scan queues for both profiles: the api publishes to them and the worker consumes.
 * Rejected messages (after retries) are routed through the default exchange to the DLQ.
 */
@Configuration(proxyBeanMethods = false)
public class RabbitConfig {

    @Bean
    Declarables scanQueues() {
        Queue dlq = QueueBuilder.durable(ScanQueues.SCAN_REQUESTED_DLQ).build();
        Queue requested = QueueBuilder.durable(ScanQueues.SCAN_REQUESTED)
                .deadLetterExchange("")
                .deadLetterRoutingKey(ScanQueues.SCAN_REQUESTED_DLQ)
                .build();
        // Not durable: progress is only interesting while someone watches it.
        FanoutExchange progress = new FanoutExchange(ScanQueues.SCAN_PROGRESS_EXCHANGE, false, false);
        return new Declarables(dlq, requested, progress);
    }

    /** JSON messages; only classes from the scan package are deserialized. */
    @Bean
    MessageConverter messageConverter() {
        return new JacksonJsonMessageConverter("com.websecscanner.scan");
    }

    /** Declares the queues at startup instead of waiting for the first connection. */
    @Bean
    ApplicationRunner declareScanQueues(AmqpAdmin amqpAdmin) {
        return args -> amqpAdmin.initialize();
    }
}
