package com.websecscanner.scanner.headers;

import static com.websecscanner.scanner.headers.HeadersAnalyzer.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.List;
import org.junit.jupiter.api.Test;

class HeadersAnalyzerTest {

    private static List<String> checkIds(String url, HttpHeaders headers) {
        return analyze(URI.create(url), headers).stream().map(ModuleFinding::checkId).toList();
    }

    private static List<String> fixture(String url, String file) {
        return checkIds(url, Fixtures.load("headers/" + file).headers());
    }

    private static ModuleFinding find(List<ModuleFinding> findings, String checkId) {
        return findings.stream().filter(f -> f.checkId().equals(checkId)).findFirst().orElseThrow();
    }

    @Test
    void github_hasStrongHeaders() {
        // HSTS 1y, CSP default-src 'none', XFO deny, nosniff; no Permissions-Policy.
        assertThat(fixture("https://github.com/", "github.txt")).containsExactly(PERMISSIONS_MISSING);
    }

    @Test
    void exampleCom_hasNoSecurityHeaders() {
        assertThat(fixture("https://example.com/", "example-com.txt")).containsExactlyInAnyOrder(
                HSTS_MISSING, CSP_MISSING, XCTO_MISSING, CLICKJACKING, REFERRER_MISSING, PERMISSIONS_MISSING);
    }

    @Test
    void phpNet_hstsOk_noVersionInCdnServerName() {
        // max-age=15768000 (~182 days) is above the minimum; "BunnyCDN-BS1-967" is not a version.
        assertThat(fixture("https://www.php.net/", "php-net.txt")).containsExactlyInAnyOrder(
                CSP_MISSING, XCTO_MISSING, REFERRER_MISSING);
    }

    @Test
    void neverssl_plainHttpWithApacheVersion() {
        var findings = analyze(URI.create("http://neverssl.com/"), Fixtures.load("headers/neverssl-http.txt").headers());

        assertThat(findings).extracting(ModuleFinding::checkId).contains(NO_HTTPS, VERSION_EXPOSED)
                .doesNotContain(HSTS_MISSING);
        assertThat(find(findings, VERSION_EXPOSED).evidence()).containsEntry("value", "Apache/2.4.68 ()");
    }

    @Test
    void uol_cspWithoutScriptRulesAndUnsafeReferrer() {
        var findings = analyze(URI.create("https://www.uol.com.br/"), Fixtures.load("headers/uol.txt").headers());

        assertThat(findings).extracting(ModuleFinding::checkId)
                .contains(CSP_UNSAFE, REFERRER_UNSAFE, VERSION_EXPOSED)
                .doesNotContain(CLICKJACKING, CSP_MISSING); // frame-ancestors 'self' protects
        assertThat(find(findings, CSP_UNSAFE).evidence().get("issues")).isEqualTo(List.of("no-script-restriction"));
        assertThat(find(findings, REFERRER_UNSAFE).evidence()).containsEntry("policy", "no-referrer-when-downgrade");
    }

    @Test
    void mercadolivre_nonceIgnoresUnsafeInlineButFlagsUnsafeEval() {
        var findings = analyze(URI.create("https://www.mercadolivre.com.br/"),
                Fixtures.load("headers/mercadolivre.txt").headers());

        assertThat(find(findings, CSP_UNSAFE).evidence().get("issues")).isEqualTo(List.of("unsafe-eval"));
    }

    @Test
    void google_reportOnlyCspDoesNotCount() {
        var findings = analyze(URI.create("https://www.google.com/"), Fixtures.load("headers/google.txt").headers());

        assertThat(find(findings, CSP_MISSING).evidence()).containsEntry("reportOnly", true);
        assertThat(findings).extracting(ModuleFinding::checkId).doesNotContain(VERSION_EXPOSED); // "gws"
    }

    @Test
    void wikipedia_versionInServerHeader() {
        assertThat(fixture("https://www.wikipedia.org/", "wikipedia.txt")).contains(VERSION_EXPOSED);
    }

    @Test
    void weakHsts() {
        var findings = analyze(URI.create("https://exemplo.com/"),
                Fixtures.headers("strict-transport-security", "max-age=86400"));
        assertThat(find(findings, HSTS_WEAK).evidence()).containsEntry("maxAge", 86400L);

        assertThat(checkIds("https://exemplo.com/", Fixtures.headers("strict-transport-security", "includeSubDomains")))
                .contains(HSTS_WEAK);
    }

    @Test
    void cspScriptIssues() {
        assertThat(scriptIssues("default-src 'self'")).isEmpty();
        assertThat(scriptIssues("script-src 'self' 'unsafe-inline'")).containsExactly("unsafe-inline");
        assertThat(scriptIssues("script-src 'self' 'unsafe-inline' 'sha256-abc='")).isEmpty();
        assertThat(scriptIssues("default-src *")).containsExactly("wildcard-source");
        assertThat(scriptIssues("script-src 'nonce-x' 'strict-dynamic' https:")).isEmpty();
        assertThat(scriptIssues("img-src 'self'")).containsExactly("no-script-restriction");
        // script-src wins over default-src; first occurrence of a directive wins.
        assertThat(scriptIssues("default-src 'self'; script-src 'self' 'unsafe-eval'")).containsExactly("unsafe-eval");
        assertThat(scriptIssues("script-src 'self'; script-src *")).isEmpty();
    }

    @Test
    void anyStrictCspPolicyIsEnough() {
        var headers = Fixtures.headers(
                "content-security-policy", "script-src *",
                "content-security-policy", "script-src 'self'");
        assertThat(checkIds("https://exemplo.com/", headers)).doesNotContain(CSP_UNSAFE);
    }

    @Test
    void clickjacking() {
        assertThat(checkIds("https://e.com/", Fixtures.headers("x-frame-options", "DENY"))).doesNotContain(CLICKJACKING);
        assertThat(checkIds("https://e.com/", Fixtures.headers("x-frame-options", "ALLOW-FROM https://x.com")))
                .contains(CLICKJACKING);
        assertThat(checkIds("https://e.com/", Fixtures.headers("content-security-policy", "frame-ancestors *")))
                .contains(CLICKJACKING);
    }

    @Test
    void referrerPolicyLastValidTokenWins() {
        assertThat(checkIds("https://e.com/", Fixtures.headers("referrer-policy", "unsafe-url, strict-origin")))
                .doesNotContain(REFERRER_UNSAFE, REFERRER_MISSING);
        assertThat(checkIds("https://e.com/", Fixtures.headers("referrer-policy", "no-referrer, unsafe-url, bogus")))
                .contains(REFERRER_UNSAFE);
    }

    @Test
    void versionInXPoweredBy() {
        var findings = analyze(URI.create("https://e.com/"),
                Fixtures.headers("server", "nginx", "x-powered-by", "PHP/8.1.2"));
        assertThat(findings).filteredOn(f -> f.checkId().equals(VERSION_EXPOSED))
                .singleElement()
                .satisfies(f -> assertThat(f.fingerprintKey()).isEqualTo("x-powered-by"));
    }

    @Test
    void httpVariant() {
        assertThat(analyzeHttpVariant(URI.create("http://e.com/"), 200)).isPresent();
        assertThat(analyzeHttpVariant(URI.create("https://e.com/"), 200)).isEmpty();
        assertThat(analyzeHttpVariant(URI.create("http://e.com/"), 404)).isEmpty();
    }
}
