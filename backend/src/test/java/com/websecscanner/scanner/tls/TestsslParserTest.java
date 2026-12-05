package com.websecscanner.scanner.tls;

import static com.websecscanner.scanner.tls.TestsslParser.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Real testssl.sh 3.2.5 output (-p -S -s --jsonfile) against github.com and badssl.com hosts. */
public class TestsslParserTest {

    public static String fixture(String name) {
        try (InputStream in = TestsslParserTest.class.getResourceAsStream("/fixtures/tls/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static List<ModuleFinding> parseFixture(String name) throws ScannerException {
        return parse(fixture(name));
    }

    private static List<String> ids(List<ModuleFinding> findings) {
        return findings.stream().map(ModuleFinding::checkId).toList();
    }

    private static ModuleFinding find(List<ModuleFinding> findings, String id) {
        return findings.stream().filter(f -> f.checkId().equals(id)).findFirst().orElseThrow();
    }

    @Test
    void github_onlyObsoleteCbcCiphers() throws Exception {
        assertThat(ids(parseFixture("github_com.json"))).containsExactly(OBSOLETE_CIPHERS);
    }

    @Test
    void expired() throws Exception {
        var findings = parseFixture("expired_badssl_com.json");

        assertThat(ids(findings)).contains(CERT_EXPIRED, LEGACY_TLS, TRIPLE_DES, TLS13_MISSING)
                .doesNotContain(CERT_UNTRUSTED, CERT_EXPIRING, CERT_HOSTNAME);
        assertThat(find(findings, CERT_EXPIRED).evidence()).containsEntry("notAfter", "2015-04-12 23:59");
        assertThat(find(findings, LEGACY_TLS).evidence().get("protocols")).isEqualTo(List.of("TLS 1.0", "TLS 1.1"));
    }

    @Test
    void wrongHost() throws Exception {
        var findings = parseFixture("wrong_host_badssl_com.json");

        assertThat(ids(findings)).contains(CERT_HOSTNAME).doesNotContain(CERT_UNTRUSTED, CERT_EXPIRED);
    }

    @Test
    void selfSignedAndUntrustedRoot() throws Exception {
        assertThat(find(parseFixture("self-signed_badssl_com.json"), CERT_UNTRUSTED).evidence())
                .containsEntry("reason", "failed (self signed).");
        assertThat(ids(parseFixture("untrusted-root_badssl_com.json"))).contains(CERT_UNTRUSTED);
    }

    @Test
    void tls10Only_downgradeTextIsNotOffered() throws Exception {
        var findings = parseFixture("tls-v1-0_badssl_com_1010.json");

        assertThat(find(findings, LEGACY_TLS).evidence().get("protocols")).isEqualTo(List.of("TLS 1.0"));
        assertThat(ids(findings)).contains(NO_FORWARD_SECRECY, TLS13_MISSING);
    }

    @Test
    void interruptedScanIsAnError() {
        assertThatThrownBy(() -> parseFixture("rc4_badssl_com.json")).isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> parseFixture("3des_badssl_com.json")).isInstanceOf(ScannerException.class);
    }

    @Test
    void invalidJsonIsAnError() {
        assertThatThrownBy(() -> parse("not json")).isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> parse("{}")).isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> parse("[]")).isInstanceOf(ScannerException.class);
    }

    @Test
    void syntheticWeakCertificateAndCiphers() throws Exception {
        String json = """
                [
                 {"id":"SSLv3","severity":"HIGH","finding":"offered (NOT ok)"},
                 {"id":"TLS1_2","severity":"OK","finding":"offered"},
                 {"id":"TLS1_3","severity":"OK","finding":"offered with final"},
                 {"id":"cipherlist_NULL","severity":"OK","finding":"not offered"},
                 {"id":"cipherlist_LOW","severity":"HIGH","finding":"offered (NOT ok)"},
                 {"id":"cipherlist_EXPORT","severity":"CRITICAL","finding":"offered (NOT ok)"},
                 {"id":"cert_signatureAlgorithm <hostCert#1>","severity":"MEDIUM","finding":"SHA1 with RSA"},
                 {"id":"cert_keySize <hostCert#1>","severity":"MEDIUM","finding":"RSA 1024 bits (exponent is 65537)"},
                 {"id":"cert_expirationStatus <hostCert#1>","severity":"MEDIUM","finding":"12 < 30 days"},
                 {"id":"cert_notAfter <hostCert#1>","severity":"MEDIUM","finding":"2026-12-17 23:59"}
                ]
                """;
        var findings = parse(json);

        assertThat(ids(findings)).containsExactlyInAnyOrder(
                SSL_PROTOCOL, WEAK_CIPHERS, CERT_WEAK_SIGNATURE, CERT_WEAK_KEY, CERT_EXPIRING);
        assertThat(find(findings, WEAK_CIPHERS).evidence().get("categories")).isEqualTo(List.of("EXPORT", "LOW"));
        assertThat(find(findings, CERT_EXPIRING).evidence()).containsEntry("daysLeft", 12);
    }

    @Test
    void keySizeRules() {
        assertThat(isWeakKey("RSA 2048 bits (exponent is 65537)")).isFalse();
        assertThat(isWeakKey("RSA 1024 bits")).isTrue();
        assertThat(isWeakKey("EC 256 bits (curve P-256)")).isFalse();
        assertThat(isWeakKey("EC 192 bits")).isTrue();
        assertThat(isWeakKey("unknown")).isFalse();
    }
}
