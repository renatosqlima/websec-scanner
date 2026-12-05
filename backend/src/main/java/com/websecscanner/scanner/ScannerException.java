package com.websecscanner.scanner;

/** A module could not finish. Recorded in the scan's moduleErrors; the other modules still run. */
public class ScannerException extends Exception {

    public ScannerException(String message) {
        super(message);
    }

    public ScannerException(String message, Throwable cause) {
        super(message, cause);
    }
}
