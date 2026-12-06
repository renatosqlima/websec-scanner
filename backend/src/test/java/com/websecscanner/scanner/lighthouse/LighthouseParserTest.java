package com.websecscanner.scanner.lighthouse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Fixtures: real Lighthouse 13.7 reports (CLI, mobile, pt-BR) of example.com and uol.com.br, trimmed
 * to the categories and audits the parser reads, inside the PageSpeed Insights envelope.
 */
class LighthouseParserTest {

    static String fixture(String name) throws IOException {
        try (var in = LighthouseParserTest.class.getResourceAsStream("/fixtures/lighthouse/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @SuppressWarnings("unchecked")
    @Test
    void fastSiteHasHighScoresAndOneAccessibilityIssue() throws Exception {
        ModuleFinding finding = LighthouseParser.parse(fixture("example-com.json")).getFirst();

        assertThat(finding.checkId()).isEqualTo("lighthouse.scores");
        assertThat(finding.severity()).isEqualTo(Severity.INFO);
        assertThat((Map<String, Object>) finding.evidence().get("scores")).containsExactly(
                Map.entry("performance", 99), Map.entry("accessibility", 96),
                Map.entry("bestPractices", 100), Map.entry("seo", 80));
        assertThat((Map<String, Object>) finding.evidence().get("metrics"))
                .containsEntry("lcp", "0,9 s").containsEntry("tbt", "130 ms").containsEntry("cls", "0");
        assertThat((Map<String, Object>) finding.evidence().get("failing"))
                .containsEntry("accessibility", List.of("O documento não tem um ponto de referência principal."));
        assertThat(finding.evidence()).containsEntry("url", "https://example.com/");
    }

    @SuppressWarnings("unchecked")
    @Test
    void heavySiteListsWorstAuditsPerCategory() throws Exception {
        Map<String, Object> evidence = LighthouseParser.parse(fixture("uol.json")).getFirst().evidence();

        assertThat((Map<String, Object>) evidence.get("scores")).containsEntry("performance", 76)
                .containsEntry("bestPractices", 54);
        Map<String, List<String>> failing = (Map<String, List<String>>) evidence.get("failing");
        assertThat(failing).containsOnlyKeys("accessibility", "bestPractices", "seo");
        assertThat(failing.get("accessibility")).hasSizeLessThanOrEqualTo(LighthouseParser.MAX_AUDITS_PER_CATEGORY)
                .contains("As cores de primeiro e segundo plano não têm uma taxa de contraste suficiente.");
        assertThat(failing.get("seo")).containsExactly("Os links não são rastreáveis");
    }

    @Test
    void pageThatDidNotLoadIsAModuleError() {
        assertThatThrownBy(() -> LighthouseParser.parse(
                "{\"lighthouseResult\":{\"runtimeError\":{\"code\":\"FAILED_DOCUMENT_REQUEST\"},\"categories\":{}}}"))
                .isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> LighthouseParser.parse("not json")).isInstanceOf(ScannerException.class);
    }
}
