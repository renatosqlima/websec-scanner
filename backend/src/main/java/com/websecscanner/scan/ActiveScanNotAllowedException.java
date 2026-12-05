package com.websecscanner.scan;

public class ActiveScanNotAllowedException extends RuntimeException {

    public ActiveScanNotAllowedException() {
        super("O scan ativo exige login e domínio verificado.");
    }
}
