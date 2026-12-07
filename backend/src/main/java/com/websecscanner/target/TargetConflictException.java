package com.websecscanner.target;

/** Duplicate host, too many targets or monitoring an unverified site. The text comes from messages*.properties. */
public class TargetConflictException extends RuntimeException {

    private final String messageKey;
    private final Object[] messageArgs;

    public TargetConflictException(String messageKey, Object... messageArgs) {
        super(messageKey);
        this.messageKey = messageKey;
        this.messageArgs = messageArgs.clone();
    }

    public String messageKey() {
        return messageKey;
    }

    public Object[] messageArgs() {
        return messageArgs.clone();
    }
}
