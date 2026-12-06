package com.websecscanner.scanner.jssecrets;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The keys below are made up and assembled at run time, so no file in the repository holds
 * something that looks like a live credential (and push protection never blocks it).
 */
class SecretScannerTest {

    static String repeat(String s, int n) {
        return s.repeat(n);
    }

    static final String AWS = "AKIA" + "Q3EGRZ4NWXK7PLM2";
    static final String STRIPE = "sk_" + "live_" + "51HxQz" + repeat("a1B2c3", 5);
    static final String GITHUB = "ghp" + "_" + repeat("aB3d", 9);
    static final String GOOGLE = "AIza" + "Sy" + repeat("Ab1_-", 6) + "Xyz";
    static final String SLACK_HOOK = "https://hooks.slack.com/services/" + "T0ABCDEFG/B0HIJKLMN/" + repeat("aB3dE", 5);
    static final String PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\\n" + repeat("MIIEowIBAAKCAQEAx", 4) + "\\n";
    static final String OPENAI = "sk-" + "proj-" + repeat("Ab3_", 6) + "T3Blbk" + "FJ" + repeat("cD4-", 6);

    /** A minified bundle the way build tools emit it, with keys inlined by mistake. */
    static String bundle() {
        return "!function(e){var t={stripe:\"" + STRIPE + "\",aws:{accessKeyId:\"" + AWS + "\"},"
                + "maps:\"" + GOOGLE + "\"};fetch(\"" + SLACK_HOOK + "\",{method:\"POST\"});"
                + "const k='" + PEM + "';e.gh=\"" + GITHUB + "\";e.ai=\"" + OPENAI + "\"}(window);";
    }

    @Test
    void findsEachKnownFormatOnce() {
        List<SecretScanner.Match> matches = SecretScanner.scan(bundle() + bundle());

        assertThat(matches).extracting(SecretScanner.Match::label).containsExactlyInAnyOrder(
                "Chave privada (PEM)", "Chave de acesso da AWS", "Chave secreta do Stripe", "Token do GitHub",
                "Chave da OpenAI", "Webhook do Slack", "Chave de API do Google");
        assertThat(matches).filteredOn(m -> m.checkId().equals(SecretScanner.GOOGLE_API_KEY))
                .extracting(SecretScanner.Match::severity).containsExactly(Severity.LOW);
        assertThat(matches).filteredOn(m -> m.checkId().equals(SecretScanner.WEBHOOK)).hasSize(1);
    }

    @Test
    void neverReturnsTheWholeValue() {
        for (SecretScanner.Match m : SecretScanner.scan(bundle())) {
            assertThat(m.masked()).doesNotContain(STRIPE).doesNotContain(AWS).doesNotContain(GITHUB)
                    .doesNotContain(GOOGLE).doesNotContain(SLACK_HOOK).doesNotContain("MIIEowIBAAKCAQEAx")
                    .doesNotContain(OPENAI);
            assertThat(m.hash()).hasSize(64);
        }
        assertThat(SecretScanner.mask(STRIPE)).startsWith("sk_live_").contains("caracteres");
    }

    @Test
    void ignoresPlaceholdersPublicKeysAndLookAlikes() {
        String text = "AKIAIOSFODNN7EXAMPLE pk_live_" + repeat("a1B2c3", 5)
                + " sk_test_" + repeat("a1B2c3", 5)
                + " -----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
                + " forge.pki.privateKeyToPem=function(){return '-----BEGIN RSA PRIVATE KEY-----'+t}"
                + " AKIA1234 ghp_short xoxb-YOUR-TOKEN-HERE";

        assertThat(SecretScanner.scan(text)).isEmpty();
    }
}
