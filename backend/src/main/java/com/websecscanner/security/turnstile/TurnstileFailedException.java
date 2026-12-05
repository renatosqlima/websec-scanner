package com.websecscanner.security.turnstile;

public class TurnstileFailedException extends RuntimeException {

    public TurnstileFailedException() {
        super("Não foi possível confirmar que você não é um robô. Refaça a verificação e tente de novo.");
    }
}
