package com.websecscanner.scan;

public class ScanNotFoundException extends RuntimeException {

    public ScanNotFoundException() {
        super("Scan não encontrado.");
    }
}
