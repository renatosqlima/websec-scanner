package com.websecscanner.security.turnstile;

public class TurnstileUnavailableException extends RuntimeException {

    public TurnstileUnavailableException(Throwable cause) {
        super("Não foi possível confirmar a verificação anti-robô agora. Tente de novo em instantes.", cause);
    }
}
