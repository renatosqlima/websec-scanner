package com.websecscanner.scanner.jslibs;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Real retire.js 6.1.2 output ({@code --outputformat json}) for a folder with jQuery 1.8.1,
 * AngularJS 1.2.0, jQuery 3.7.1 and an app script; only the vulnerable ones are listed.
 */
class RetireParserTest {

    static String fixture(String name) {
        try (InputStream in = RetireParserTest.class.getResourceAsStream("/fixtures/js-libs/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Test
    void readsVulnerableComponents() throws Exception {
        List<RetireParser.Detection> detections = RetireParser.parse(fixture("retire.json"));

        assertThat(detections).extracting(RetireParser.Detection::component, RetireParser.Detection::version)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("jquery", "1.8.1"),
                        org.assertj.core.groups.Tuple.tuple("angularjs", "1.2.0"));
        RetireParser.Detection jquery = detections.getFirst();
        assertThat(jquery.file()).isEqualTo("/workspace/js/0/jquery.min.js");
        assertThat(jquery.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(jquery.vulnerabilities()).anySatisfy(v -> {
            assertThat(v.cves()).containsExactly("CVE-2019-11358");
            assertThat(v.fixedIn()).isEqualTo("3.4.0");
            assertThat(v.reference()).startsWith("https://");
        });
        assertThat(detections.get(1).severity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void nothingVulnerable() throws Exception {
        assertThat(RetireParser.parse("{\"version\":\"6.1.2\",\"data\":[],\"messages\":[],\"errors\":[]}")).isEmpty();
    }

    @Test
    void errorsAreNotAnAllClear() {
        assertThatThrownBy(() -> RetireParser.parse(
                "{\"data\":[],\"errors\":[\"Could not download repository\"]}")).isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> RetireParser.parse("not json")).isInstanceOf(ScannerException.class);
        assertThatThrownBy(() -> RetireParser.parse("{}")).isInstanceOf(ScannerException.class);
    }

    @Test
    void mapsSeverities() {
        assertThat(RetireParser.severity("critical")).isEqualTo(Severity.CRITICAL);
        assertThat(RetireParser.severity("HIGH")).isEqualTo(Severity.HIGH);
        assertThat(RetireParser.severity("low")).isEqualTo(Severity.LOW);
        assertThat(RetireParser.severity("")).isEqualTo(Severity.LOW);
    }
}
