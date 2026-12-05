package com.websecscanner.scan;

public enum ScanStatus {
    PENDING,
    RUNNING,
    COMPLETED,
    FAILED;

    public boolean isFinished() {
        return this == COMPLETED || this == FAILED;
    }
}
