package com.websecscanner.security.turnstile;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Cloudflare Turnstile on anonymous scans.
 *
 * @param enabled when false, scans are accepted without a token (local dev without internet only)
 * @param siteKey public key, sent to the frontend
 * @param secretKey private key, from TURNSTILE_SECRET_KEY; never logged nor returned
 */
@ConfigurationProperties("scanner.turnstile")
public record TurnstileProperties(Boolean enabled, String siteKey, String secretKey) {

    public TurnstileProperties {
        enabled = enabled == null || enabled;
    }

    boolean configured() {
        return siteKey != null && !siteKey.isBlank() && secretKey != null && !secretKey.isBlank();
    }

    @Override
    public String toString() {
        return "TurnstileProperties[enabled=" + enabled + ", siteKey=" + siteKey + "]";
    }
}
