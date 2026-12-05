package com.websecscanner.security.turnstile;

/** Checks a Turnstile token with Cloudflare. */
public interface TurnstileVerifier {

    /**
     * @return true when Cloudflare confirms the token
     * @throws TurnstileUnavailableException when Cloudflare cannot be reached
     */
    boolean verify(String token, String remoteIp);
}
