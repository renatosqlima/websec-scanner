package com.websecscanner.scanner;

/** A module could not finish. Recorded in the scan's moduleErrors; the other modules still run. */
public class ScannerException extends Exception {

    /** pt-BR text safe to show in moduleErrors (no target content); null means a generic message. */
    private String userMessage;

    public ScannerException(String message) {
        super(message);
    }

    /** An error whose message is written for the user and goes to moduleErrors as is. */
    public static ScannerException forUser(String userMessage) {
        ScannerException e = new ScannerException(userMessage);
        e.userMessage = userMessage;
        return e;
    }

    public String userMessage() {
        return userMessage;
    }

    public ScannerException(String message, Throwable cause) {
        super(message, cause);
    }
}
