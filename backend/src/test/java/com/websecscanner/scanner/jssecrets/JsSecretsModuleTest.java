package com.websecscanner.scanner.jssecrets;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.PageScript;
import com.websecscanner.scanner.ScanContext;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JsSecretsModuleTest {

    @Test
    void reportsEachCredentialOnceWithWhereItAppears() throws Exception {
        String html = "<html><script>var cfg={maps:\"" + SecretScannerTest.GOOGLE + "\"}</script></html>";
        var main = Fixtures.response("https://loja.exemplo.com/", 200, Fixtures.headers(), html);
        var scripts = List.of(
                new PageScript(URI.create("https://loja.exemplo.com/app.js"), SecretScannerTest.bundle()),
                new PageScript(URI.create("https://loja.exemplo.com/vendor.js"), "x=\"" + SecretScannerTest.AWS + "\""),
                new PageScript(null, "var cfg={maps:\"" + SecretScannerTest.GOOGLE + "\"}")); // inline: already in the HTML
        var ctx = new ScanContext(UUID.randomUUID(), ScanType.PASSIVE, main.target(), Fixtures.page(main, null, scripts));

        List<ModuleFinding> findings = new JsSecretsModule().scan(ctx);

        ModuleFinding google = findings.stream().filter(f -> f.checkId().equals(SecretScanner.GOOGLE_API_KEY))
                .findFirst().orElseThrow();
        assertThat(google.evidence().get("urls"))
                .isEqualTo(List.of("https://loja.exemplo.com/", "https://loja.exemplo.com/app.js"));
        ModuleFinding aws = findings.stream().filter(f -> "Chave de acesso da AWS".equals(f.evidence().get("type")))
                .findFirst().orElseThrow();
        assertThat(aws.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(aws.evidence().get("urls"))
                .isEqualTo(List.of("https://loja.exemplo.com/app.js", "https://loja.exemplo.com/vendor.js"));
        assertThat(findings).hasSize(7);
        assertThat(findings.toString()).doesNotContain(SecretScannerTest.AWS).doesNotContain(SecretScannerTest.STRIPE);
        // Same key, same fingerprint key, scan after scan.
        assertThat(new JsSecretsModule().scan(ctx)).extracting(ModuleFinding::fingerprintKey)
                .containsExactlyElementsOf(findings.stream().map(ModuleFinding::fingerprintKey).toList());
    }

    @Test
    void cleanPageHasNoFindings() throws Exception {
        var main = Fixtures.response("https://exemplo.com/", 200, Fixtures.headers(), "<html>ok</html>");
        var ctx = new ScanContext(UUID.randomUUID(), ScanType.PASSIVE, main.target(), Fixtures.page(main, null));

        assertThat(new JsSecretsModule().scan(ctx)).isEmpty();
    }
}
