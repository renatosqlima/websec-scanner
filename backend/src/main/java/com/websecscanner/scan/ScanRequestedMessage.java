package com.websecscanner.scan;

import java.util.UUID;

/** Queue message: only the scan id; the worker reads everything else from the database. */
public record ScanRequestedMessage(UUID scanId) {
}
