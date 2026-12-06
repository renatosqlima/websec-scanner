package com.websecscanner.scan;

/** An authenticated scan was requested in a way that cannot run. */
public class AuthenticatedScanNotAllowedException extends RuntimeException {

    public enum Reason {
        ACTIVE_REQUIRED("O scan autenticado só roda junto com o scan ativo."),
        NOT_CONFIGURED("O scan autenticado não está disponível neste servidor (falta a SCAN_CREDENTIALS_KEY)."),
        OTHER_HOST("A URL de login e as páginas precisam ser do mesmo host e porta do scan."),
        SAME_ACCOUNT("As contas A e B precisam ser diferentes.");

        private final String message;

        Reason(String message) {
            this.message = message;
        }
    }

    private final Reason reason;

    public AuthenticatedScanNotAllowedException(Reason reason) {
        super(reason.message);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
