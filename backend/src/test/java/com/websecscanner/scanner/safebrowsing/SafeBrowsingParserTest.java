package com.websecscanner.scanner.safebrowsing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Fixtures follow the documented v5 urls:search response (Google's test page for malware); a live
 * capture needs an API key, which the project does not have yet.
 */
class SafeBrowsingParserTest {

    static String fixture(String name) throws IOException {
        try (var in = SafeBrowsingParserTest.class.getResourceAsStream("/fixtures/safe-browsing/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void listedSiteIsOneCriticalFindingWithEveryThreatType() throws Exception {
        List<ModuleFinding> findings = SafeBrowsingParser.parse(fixture("listed.json"));

        assertThat(findings).singleElement().satisfies(f -> {
            assertThat(f.checkId()).isEqualTo("safe-browsing.listed");
            assertThat(f.severity()).isEqualTo(Severity.CRITICAL);
            assertThat(f.evidence()).containsEntry("threatTypes", List.of("MALWARE", "UNWANTED_SOFTWARE"))
                    .containsEntry("threats", List.of("Malware", "Software indesejado"))
                    .containsEntry("urls", List.of("https://testsafebrowsing.appspot.com/s/malware.html"));
        });
    }

    @Test
    void noThreatsMeansNoFinding() throws Exception {
        assertThat(SafeBrowsingParser.parse(fixture("clean.json"))).isEmpty();
        assertThat(SafeBrowsingParser.parse("{\"threats\":[]}")).isEmpty();
    }

    @Test
    void unreadableAnswerIsAModuleError() {
        assertThatThrownBy(() -> SafeBrowsingParser.parse("<html>")).isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> SafeBrowsingParser.parse("[]")).isInstanceOf(ScannerException.class);
    }
}
