package com.websecscanner.scanner.nuclei;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Real Nuclei 3.11.1 output (templates v10.5.4, -jsonl -omit-raw -omit-template) against OWASP Juice Shop. */
class NucleiParserTest {

    static String fixture(String name) {
        try (InputStream in = NucleiParserTest.class.getResourceAsStream("/fixtures/nuclei/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static ModuleFinding byTemplate(List<ModuleFinding> findings, String template) {
        return findings.stream().filter(f -> f.fingerprintKey().equals(template)).findFirst().orElseThrow();
    }

    @Test
    @SuppressWarnings("unchecked")
    void juiceShop() throws Exception {
        List<ModuleFinding> findings = NucleiParser.parse(fixture("juice-shop.jsonl"));

        assertThat(findings).extracting(ModuleFinding::checkId).containsExactly(
                NucleiParser.EXPOSED_DATA, NucleiParser.EXPOSED_DATA, NucleiParser.TECHNOLOGY);

        ModuleFinding metrics = byTemplate(findings, "http/exposures/configs/prometheus-metrics");
        assertThat(metrics.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(metrics.evidence()).containsEntry("matchedAt", "http://juice-shop:3000/metrics")
                .containsEntry("cvss", 5.3).containsKey("name").doesNotContainKey("cves");

        ModuleFinding swagger = byTemplate(findings, "http/exposures/apis/swagger-api");
        assertThat(swagger.severity()).isEqualTo(Severity.INFO);

        ModuleFinding tech = findings.getLast();
        assertThat(tech.severity()).isEqualTo(Severity.INFO);
        assertThat((List<Object>) tech.evidence().get("technologies")).contains("google-font-api", "OWASP Juice Shop");
    }

    @Test
    void headerChecksAreLeftToTheHeadersModule() throws Exception {
        assertThat(NucleiParser.parse(fixture("juice-shop.jsonl")))
                .noneMatch(f -> f.fingerprintKey().contains("http-missing-security-headers"));
    }

    @Test
    void cveTemplatesKeepTheirIds() throws Exception {
        String line = """
                {"template-id":"CVE-2021-41773","template-path":"/opt/nuclei-templates/http/cves/2021/CVE-2021-41773.yaml","info":{"name":"Apache 2.4.49 - Path Traversal","severity":"high","tags":["cve","apache"],"classification":{"cve-id":["cve-2021-41773"],"cvss-score":7.5}},"matched-at":"https://exemplo.com/cgi-bin/x","type":"http"}
                """;
        ModuleFinding f = NucleiParser.parse(line).getFirst();
        assertThat(f.checkId()).isEqualTo(NucleiParser.KNOWN_CVE);
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        assertThat(f.evidence()).containsEntry("cves", List.of("CVE-2021-41773"));
        assertThat(f.fingerprintKey()).isEqualTo("http/cves/2021/CVE-2021-41773");
    }

    @Test
    void emptyAndBrokenOutput() throws Exception {
        assertThat(NucleiParser.parse("")).isEmpty();
        assertThatThrownBy(() -> NucleiParser.parse("{not json")).isInstanceOf(ScannerException.class);
    }
}
