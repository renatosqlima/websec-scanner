package com.websecscanner.scanner.cookies;

import static com.websecscanner.scanner.cookies.CookiesAnalyzer.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

class CookiesAnalyzerTest {

    private static List<ModuleFinding> fixture(String url, String file) {
        return analyze(URI.create(url), Fixtures.load("cookies/" + file).headers());
    }

    private static List<String> keys(List<ModuleFinding> findings, String checkId) {
        return findings.stream().filter(f -> f.checkId().equals(checkId)).map(ModuleFinding::fingerprintKey).toList();
    }

    @Test
    void github() {
        var findings = fixture("https://github.com/", "github.txt");

        assertThat(keys(findings, SECURE_MISSING)).isEmpty();
        assertThat(keys(findings, SAMESITE_MISSING)).isEmpty();
        assertThat(keys(findings, HTTPONLY_MISSING)).containsExactly("_octo");
    }

    @Test
    void google() {
        var findings = fixture("https://www.google.com/", "google.txt");

        assertThat(keys(findings, SECURE_MISSING)).containsExactly("NID");
        assertThat(keys(findings, SAMESITE_MISSING)).containsExactly("NID");
        assertThat(keys(findings, HTTPONLY_MISSING)).containsExactly("__Secure-STRP");
    }

    @Test
    void mercadolivre_ignoresDeletionsAndDuplicates() {
        var findings = fixture("https://www.mercadolivre.com.br/", "mercadolivre.txt");

        assertThat(keys(findings, SECURE_MISSING)).isEmpty();
        assertThat(keys(findings, HTTPONLY_MISSING)).containsExactlyInAnyOrder("_d2id", "_mldataSessionId");
        assertThat(keys(findings, SAMESITE_MISSING)).containsExactly("_mldataSessionId");
        assertThat(findings).extracting(ModuleFinding::fingerprintKey).doesNotContain("x-theme"); // expired in 1970
    }

    @Test
    void wikipedia_attributesWithoutSpaces() {
        var findings = fixture("https://www.wikipedia.org/", "wikipedia.txt");

        assertThat(keys(findings, SECURE_MISSING)).isEmpty();
        assertThat(keys(findings, HTTPONLY_MISSING)).containsExactlyInAnyOrder("GeoIP", "NetworkProbeLimit");
        assertThat(keys(findings, SAMESITE_MISSING))
                .containsExactlyInAnyOrder("WMF-Last-Access", "WMF-Last-Access-Global", "GeoIP");
    }

    @Test
    void evidenceNeverContainsTheCookieValue() {
        var findings = analyze(URI.create("https://e.com/"),
                Fixtures.headers("set-cookie", "session=super-secret-value; Path=/"));

        assertThat(findings).hasSize(3).allSatisfy(f -> {
            assertThat(f.evidence()).containsEntry("cookie", "session");
            assertThat(f.evidence().toString()).doesNotContain("super-secret-value");
        });
    }

    @Test
    void secureFlagIsNotRequiredOverPlainHttp() {
        var findings = analyze(URI.create("http://e.com/"), Fixtures.headers("set-cookie", "a=1; HttpOnly; SameSite=Lax"));
        assertThat(findings).isEmpty();
    }

    @Test
    void ignoresMalformedHeaders() {
        var findings = analyze(URI.create("https://e.com/"),
                Fixtures.headers("set-cookie", "=semnome", "set-cookie", "semigual", "set-cookie", "ok=1; Secure; HttpOnly; SameSite=Strict"));
        assertThat(findings).isEmpty();
    }
}
