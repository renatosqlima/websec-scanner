package com.websecscanner.scanner.access;

import com.websecscanner.i18n.TestMessages;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class CredentialsSealerTest {

    static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    static ScanCredentials credentials() {
        return new ScanCredentials(ScanCredentials.LoginType.JSON, "https://loja.exemplo.com/rest/login", "email",
                "password", "authentication.token", new ScanCredentials.Account("a@exemplo.com", "senha-a"),
                new ScanCredentials.Account("b@exemplo.com", "senha-b"), List.of("https://loja.exemplo.com/api/1"));
    }

    private static CredentialsSealer sealer(String key, Instant now) {
        return new CredentialsSealer(key, Duration.ofHours(2), Clock.fixed(now, ZoneOffset.UTC));
    }

    @Test
    void opensWhatItSealedForTheSameScan() throws Exception {
        UUID scan = UUID.randomUUID();
        String sealed = sealer(KEY, NOW).seal(scan, credentials());

        assertThat(new String(Base64.getDecoder().decode(sealed), StandardCharsets.ISO_8859_1))
                .doesNotContain("senha-a").doesNotContain("a@exemplo.com");
        assertThat(sealer(KEY, NOW.plusSeconds(60)).open(scan, sealed)).isEqualTo(credentials());
    }

    @Test
    void sealedCredentialsOnlyOpenForTheirOwnScan() {
        String sealed = sealer(KEY, NOW).seal(UUID.randomUUID(), credentials());

        assertThatThrownBy(() -> sealer(KEY, NOW).open(UUID.randomUUID(), sealed))
                .isInstanceOf(CredentialsSealer.SealException.class)
                .extracting(e -> TestMessages.pt(e.getMessage())).isEqualTo("Não foi possível abrir as credenciais do scan.");
    }

    @Test
    void tamperedOrForeignBlobsAreRefused() {
        UUID scan = UUID.randomUUID();
        byte[] raw = Base64.getDecoder().decode(sealer(KEY, NOW).seal(scan, credentials()));
        raw[raw.length - 1] ^= 1;
        String tampered = Base64.getEncoder().encodeToString(raw);
        String otherKey = Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

        assertThatThrownBy(() -> sealer(KEY, NOW).open(scan, tampered)).isInstanceOf(CredentialsSealer.SealException.class);
        assertThatThrownBy(() -> sealer(otherKey, NOW).open(scan, sealer(KEY, NOW).seal(scan, credentials())))
                .isInstanceOf(CredentialsSealer.SealException.class);
        assertThatThrownBy(() -> sealer(KEY, NOW).open(scan, "não é base64"))
                .isInstanceOf(CredentialsSealer.SealException.class);
    }

    @Test
    void expiredCredentialsAreRefused() {
        UUID scan = UUID.randomUUID();
        String sealed = sealer(KEY, NOW).seal(scan, credentials());

        assertThatThrownBy(() -> sealer(KEY, NOW.plus(Duration.ofHours(2)).plusSeconds(1)).open(scan, sealed))
                .isInstanceOf(CredentialsSealer.SealException.class)
                .extracting(e -> TestMessages.en(e.getMessage())).asString().contains("expired");
    }

    @Test
    void withoutAKeyNothingIsSealedOrOpened() {
        CredentialsSealer none = sealer("", NOW);

        assertThat(none.configured()).isFalse();
        assertThatThrownBy(() -> none.seal(UUID.randomUUID(), credentials())).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> none.open(UUID.randomUUID(), "x"))
                .extracting(e -> TestMessages.en(e.getMessage())).asString().contains("SCAN_CREDENTIALS_KEY");
    }

    @Test
    void keyMustBe32Bytes() {
        assertThatThrownBy(() -> sealer(Base64.getEncoder().encodeToString(new byte[16]), NOW))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void toStringNeverShowsPasswords() {
        assertThat(credentials().toString()).doesNotContain("senha-a").doesNotContain("senha-b");
    }
}
