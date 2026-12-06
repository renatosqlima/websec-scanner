package com.websecscanner.scan;

/** An active scan was requested without login or for a host the user has not verified. */
public class ActiveScanNotAllowedException extends RuntimeException {

    public enum Reason {
        LOGIN_REQUIRED("O scan ativo exige login."),
        DOMAIN_NOT_VERIFIED("O scan ativo só roda em sites que você cadastrou e verificou. Verifique este host em Meus sites.");

        private final String message;

        Reason(String message) {
            this.message = message;
        }
    }

    private final Reason reason;

    public ActiveScanNotAllowedException(Reason reason) {
        super(reason.message);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
