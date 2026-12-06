package com.websecscanner.target;

public class VerificationFailedException extends RuntimeException {

    private final DomainVerifier.Outcome outcome;

    public VerificationFailedException(DomainVerifier.Outcome outcome) {
        super(outcome.message());
        this.outcome = outcome;
    }

    public DomainVerifier.Outcome outcome() {
        return outcome;
    }
}
