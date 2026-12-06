package com.websecscanner.scanner.jslibs;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsLibsModuleTest {

    @Test
    void oneFindingPerLibraryWithTheScriptUrl() throws Exception {
        var detections = RetireParser.parse(RetireParserTest.fixture("retire.json"));
        Map<String, String> sources = Map.of(
                "0", "https://cdn.exemplo.net/jquery.min.js",
                "1", "https://loja.exemplo.com/ (script inline)");

        List<ModuleFinding> findings = JsLibsModule.toFindings(detections, Path.of("/workspace/js"), sources);

        assertThat(findings).extracting(ModuleFinding::fingerprintKey).containsExactly("jquery", "angularjs");
        ModuleFinding jquery = findings.getFirst();
        assertThat(jquery.checkId()).isEqualTo(JsLibsModule.VULNERABLE_LIBRARY);
        assertThat(jquery.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(jquery.evidence()).containsEntry("library", "jquery")
                .containsEntry("versions", List.of("1.8.1"))
                .containsEntry("urls", List.of("https://cdn.exemplo.net/jquery.min.js"))
                .containsEntry("vulnerabilityCount", 7);
        assertThat((List<?>) jquery.evidence().get("vulnerabilities")).hasSizeLessThanOrEqualTo(
                JsLibsModule.MAX_VULNERABILITIES_IN_EVIDENCE);
        // Highest severity first.
        Map<?, ?> first = (Map<?, ?>) ((List<?>) findings.get(1).evidence().get("vulnerabilities")).getFirst();
        assertThat(first.get("severity")).isEqualTo("HIGH");
        assertThat(findings.get(1).severity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void savedFileNamesAreSafe() {
        assertThat(JsLibsModule.fileName(URI.create("https://x.com/js/jquery-1.8.1.min.js?v=1")))
                .isEqualTo("jquery-1.8.1.min.js");
        assertThat(JsLibsModule.fileName(URI.create("https://x.com/bundle"))).isEqualTo("bundle.js");
        assertThat(JsLibsModule.fileName(URI.create("https://x.com/"))).isEqualTo("script.js");
        assertThat(JsLibsModule.fileName(URI.create("https://x.com/..%2F..%2Fetc%2Fpasswd")))
                .doesNotContain("/").doesNotStartWith(".");
    }
}
