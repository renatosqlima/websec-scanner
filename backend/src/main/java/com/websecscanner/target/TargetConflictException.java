package com.websecscanner.target;

/** Duplicate host or too many targets for one user. */
public class TargetConflictException extends RuntimeException {

    public TargetConflictException(String message) {
        super(message);
    }
}
