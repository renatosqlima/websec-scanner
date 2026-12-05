package com.websecscanner.security.turnstile;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class TurnstileGuardTest {

    private final List<String> calls = new ArrayList<>();
    private final TurnstileVerifier verifier = (token, ip) -> {
        calls.add(token + "@" + ip);
        return token.equals("ok");
    };
    private final TurnstileGuard guard =
            new TurnstileGuard(new TurnstileProperties(true, "site", "secret"), verifier);

    @Test
    void acceptsTokensConfirmedByCloudflare() {
        assertThatNoException().isThrownBy(() -> guard.check("ok", "203.0.113.7"));
        assertThat(calls).containsExactly("ok@203.0.113.7");
    }

    @Test
    void rejectsMissingOversizedOrRefusedTokens() {
        assertThatThrownBy(() -> guard.check(null, "ip")).isInstanceOf(TurnstileFailedException.class);
        assertThatThrownBy(() -> guard.check(" ", "ip")).isInstanceOf(TurnstileFailedException.class);
        assertThatThrownBy(() -> guard.check("x".repeat(2049), "ip")).isInstanceOf(TurnstileFailedException.class);
        assertThat(calls).isEmpty(); // no siteverify call for obviously bad tokens
        assertThatThrownBy(() -> guard.check("forjado", "ip")).isInstanceOf(TurnstileFailedException.class);
    }

    @Test
    void disabledSkipsTheCheckAndHidesTheSiteKey() {
        TurnstileGuard off = new TurnstileGuard(new TurnstileProperties(false, null, null), verifier);
        assertThatNoException().isThrownBy(() -> off.check(null, "ip"));
        assertThat(off.siteKey()).isNull();
        assertThat(guard.siteKey()).isEqualTo("site");
    }

    @Test
    void enabledWithoutKeysRefusesToStart() {
        assertThatThrownBy(() -> new TurnstileGuard(new TurnstileProperties(null, "site", ""), verifier))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TURNSTILE_SECRET_KEY");
    }

    @Test
    void secretIsNotInToString() {
        assertThat(new TurnstileProperties(true, "site", "s3cr3t").toString()).doesNotContain("s3cr3t");
    }

    @Test
    void parsesSiteverifyAnswers() {
        assertThat(CloudflareTurnstileVerifier.parse("""
                {"success":true,"challenge_ts":"2026-12-05T22:00:00Z","hostname":"localhost","error-codes":[]}""")).isTrue();
        assertThat(CloudflareTurnstileVerifier.parse("""
                {"success":false,"error-codes":["invalid-input-response"]}""")).isFalse();
        assertThat(CloudflareTurnstileVerifier.parse("{}")).isFalse();
    }
}
