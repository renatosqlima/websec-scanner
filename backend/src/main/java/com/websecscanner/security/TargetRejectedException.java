package com.websecscanner.security;

/** Thrown when a target fails the SSRF checks. The message is safe to show to the user. */
public class TargetRejectedException extends RuntimeException {

    private final RejectionReason reason;

    public TargetRejectedException(RejectionReason reason) {
        super(reason.message());
        this.reason = reason;
    }

    public RejectionReason reason() {
        return reason;
    }
}
