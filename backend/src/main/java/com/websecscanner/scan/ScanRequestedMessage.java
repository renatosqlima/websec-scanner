package com.websecscanner.scan;

import java.util.UUID;

/**
 * Queue message: the scan id (the worker reads everything else from the database) and, only for an
 * authenticated scan, the test-account credentials sealed by
 * {@link com.websecscanner.scanner.access.CredentialsSealer} (AES-GCM, bound to this scan id).
 */
public record ScanRequestedMessage(UUID scanId, String sealedCredentials) {

    public ScanRequestedMessage(UUID scanId) {
        this(scanId, null);
    }

    @Override
    public String toString() {
        return "ScanRequestedMessage[scanId=" + scanId + (sealedCredentials == null ? "" : ", authenticated") + "]";
    }
}
