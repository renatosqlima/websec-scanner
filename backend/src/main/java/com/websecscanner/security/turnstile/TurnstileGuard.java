package com.websecscanner.security.turnstile;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Requires a valid Turnstile token on anonymous scans, unless Turnstile is disabled. */
@Component
@Profile("api")
public class TurnstileGuard {

    static final int MAX_TOKEN_LENGTH = 2048;

    private final TurnstileProperties properties;
    private final TurnstileVerifier verifier;

    public TurnstileGuard(TurnstileProperties properties, TurnstileVerifier verifier) {
        // Checked here (api profile only): a worker-only container has no Turnstile keys.
        if (properties.enabled() && !properties.configured()) {
            throw new IllegalStateException(
                    "Turnstile is enabled: set TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY (see .env.example)");
        }
        this.properties = properties;
        this.verifier = verifier;
    }

    public void check(String token, String remoteIp) {
        if (!properties.enabled()) {
            return;
        }
        if (token == null || token.isBlank() || token.length() > MAX_TOKEN_LENGTH
                || !verifier.verify(token, remoteIp)) {
            throw new TurnstileFailedException();
        }
    }

    /** Public site key for the frontend; null when disabled. */
    public String siteKey() {
        return properties.enabled() ? properties.siteKey() : null;
    }
}
