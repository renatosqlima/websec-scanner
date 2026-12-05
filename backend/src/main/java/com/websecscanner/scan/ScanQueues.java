package com.websecscanner.scan;

/** Names of the RabbitMQ queues used by the scan pipeline. */
public final class ScanQueues {

    public static final String SCAN_REQUESTED = "scan.requested";
    public static final String SCAN_REQUESTED_DLQ = "scan.requested.dlq";

    private ScanQueues() {
    }
}
