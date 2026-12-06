package com.websecscanner.target;

public class TargetNotFoundException extends RuntimeException {

    public TargetNotFoundException() {
        super("Site não encontrado.");
    }
}
