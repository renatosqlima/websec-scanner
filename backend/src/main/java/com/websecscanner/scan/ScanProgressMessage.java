package com.websecscanner.scan;

import java.util.List;
import java.util.UUID;

/**
 * A snapshot of a scan's progress, published by the worker on the {@code scan.progress} fanout
 * exchange (module started or finished, scan finished) and pushed to the browser by the api over SSE.
 * Snapshots, not deltas: a lost message is corrected by the next one.
 */
public record ScanProgressMessage(UUID scanId, ScanStatus status, List<ModuleProgress> modules) {

    public ScanProgressMessage {
        modules = modules == null ? List.of() : List.copyOf(modules);
    }
}
