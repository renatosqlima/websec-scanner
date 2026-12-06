package com.websecscanner.scanner.zap;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Real ZAP 2.17.1 alerts (traditional + AJAX spider and the conservative policy) against OWASP
 * Juice Shop, at most three per rule.
 */
class ZapAlertParserTest {

    private static final JsonMapper MAPPER = JsonMapper.builder().build();
    private static final String ORIGIN = "http://juice-shop:3000";

    static JsonNode fixture() {
        try (InputStream in = ZapAlertParserTest.class.getResourceAsStream("/fixtures/zap/juice-shop-alerts.json")) {
            return MAPPER.readTree(in).path("alerts");
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    @Test
    void juiceShop_onlyCorsSurvivesAndIsReportedOnce() {
        List<ModuleFinding> findings = ZapAlertParser.parse(fixture(), ORIGIN);

        // CSP, anti-clickjacking and X-Content-Type-Options are left to the headers module, low-confidence
        // and informational alerts are dropped.
        assertThat(findings).hasSize(1);
        ModuleFinding cors = findings.getFirst();
        assertThat(cors.checkId()).isEqualTo(ZapAlertParser.OTHER);
        assertThat(cors.severity()).isEqualTo(Severity.MEDIUM);
        assertThat(cors.fingerprintKey()).isEqualTo("10098");
        assertThat(cors.evidence()).containsEntry("name", "Cross-Domain Misconfiguration")
                .containsEntry("evidence", "Access-Control-Allow-Origin: *")
                .containsEntry("occurrences", 3);
    }

    @Test
    void highRiskSqlInjectionIsCriticalAndReportedPerEndpoint() throws Exception {
        JsonNode alerts = MAPPER.readTree("""
                [{"pluginId":"40018","name":"SQL Injection","risk":"High","confidence":"Medium","method":"GET",
                  "url":"http://juice-shop:3000/rest/products/search?q=%27","param":"q","attack":"'","evidence":"SQLITE_ERROR","cweid":"89"},
                 {"pluginId":"40018","name":"SQL Injection","risk":"High","confidence":"Medium","method":"GET",
                  "url":"http://juice-shop:3000/rest/products/search?q=x","param":"q","attack":"x' OR '1'='1","evidence":"","cweid":"89"},
                 {"pluginId":"40012","name":"Cross Site Scripting (Reflected)","risk":"High","confidence":"Low",
                  "url":"http://juice-shop:3000/search?q=x","param":"q"},
                 {"pluginId":"40018","name":"SQL Injection","risk":"High","confidence":"High",
                  "url":"http://juice-shop:30001/other","param":"id"}]
                """);

        List<ModuleFinding> findings = ZapAlertParser.parse(alerts, ORIGIN);

        assertThat(findings).hasSize(1); // low confidence and another port are ignored
        ModuleFinding sqli = findings.getFirst();
        assertThat(sqli.checkId()).isEqualTo(ZapAlertParser.SQL_INJECTION);
        assertThat(sqli.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(sqli.fingerprintKey()).isEqualTo("40018:/rest/products/search:q");
        assertThat(sqli.evidence()).containsEntry("param", "q").containsEntry("cwe", "89").containsEntry("occurrences", 2);
    }

    @Test
    void sameOriginIsExact() {
        assertThat(ZapAlertParser.sameOrigin("http://juice-shop:3000/a", ORIGIN)).isTrue();
        assertThat(ZapAlertParser.sameOrigin("http://juice-shop:3000", ORIGIN)).isTrue();
        assertThat(ZapAlertParser.sameOrigin("http://juice-shop:30001/a", ORIGIN)).isFalse();
        assertThat(ZapAlertParser.sameOrigin("http://juice-shop:3000.evil.net/", ORIGIN)).isFalse();
    }
}
