package com.websecscanner.scanner.cors;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.cors.CorsAnalyzer.Probe;
import java.net.http.HttpHeaders;
import org.junit.jupiter.api.Test;

class CorsAnalyzerTest {

    private static HttpHeaders fixture(String name) {
        return Fixtures.load("cors/" + name).headers();
    }

    @Test
    void reflectedOriginWithCredentials() {
        assertThat(CorsAnalyzer.evaluate(Probe.ARBITRARY, CorsAnalyzer.ATTACKER, fixture("reflect-credentials.txt")))
                .contains(new CorsAnalyzer.Result(CorsAnalyzer.ANY_ORIGIN_CREDENTIALS, Severity.HIGH));
        assertThat(CorsAnalyzer.evaluate(Probe.NULL, "null", fixture("reflect-null.txt")))
                .contains(new CorsAnalyzer.Result(CorsAnalyzer.NULL_ORIGIN_CREDENTIALS, Severity.HIGH));
    }

    @Test
    void wildcardIsNotReflection() {
        // Juice Shop answers "*", which browsers never combine with cookies
        assertThat(CorsAnalyzer.evaluate(Probe.ARBITRARY, CorsAnalyzer.ATTACKER, fixture("juice-shop-wildcard.txt"))).isEmpty();
    }

    @Test
    void withoutCredentialsOnlyArbitraryOriginCounts() {
        HttpHeaders headers = Fixtures.headers("Access-Control-Allow-Origin", "http://loja.com");
        assertThat(CorsAnalyzer.evaluate(Probe.INSECURE_SCHEME, "http://loja.com", headers)).isEmpty();
        assertThat(CorsAnalyzer.evaluate(Probe.SUFFIX, "https://loja.com.websec-cors.example",
                Fixtures.headers("Access-Control-Allow-Origin", "https://loja.com.websec-cors.example")))
                .contains(new CorsAnalyzer.Result(CorsAnalyzer.ANY_ORIGIN, Severity.LOW));
        assertThat(CorsAnalyzer.evaluate(Probe.INSECURE_SCHEME, "http://loja.com", Fixtures.headers(
                "Access-Control-Allow-Origin", "http://loja.com", "Access-Control-Allow-Credentials", "TRUE")))
                .contains(new CorsAnalyzer.Result(CorsAnalyzer.INSECURE_ORIGIN_CREDENTIALS, Severity.MEDIUM));
    }

    @Test
    void probeOrigins() {
        assertThat(Probe.SUFFIX.origin("https", "loja.com")).contains("https://loja.com.websec-cors.example");
        assertThat(Probe.INSECURE_SCHEME.origin("https", "loja.com")).contains("http://loja.com");
        assertThat(Probe.INSECURE_SCHEME.origin("http", "loja.com")).isEmpty();
    }
}
