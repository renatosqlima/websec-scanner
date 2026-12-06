package com.websecscanner.scan;

/** Names of the RabbitMQ queues and exchanges used by the scan pipeline. */
public final class ScanQueues {

    public static final String SCAN_REQUESTED = "scan.requested";
    public static final String SCAN_REQUESTED_DLQ = "scan.requested.dlq";

    /** Fanout exchange for progress snapshots; each api instance binds its own temporary queue. */
    public static final String SCAN_PROGRESS_EXCHANGE = "scan.progress";

    private ScanQueues() {
    }
}
