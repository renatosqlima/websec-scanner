package com.websecscanner.finding;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.cookies.CookiesAnalyzer;
import com.websecscanner.scanner.email.EmailAnalyzer;
import com.websecscanner.scanner.email.FixtureDns;
import com.websecscanner.scanner.headers.HeadersAnalyzer;
import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class FindingCatalogTest {

    private final FindingCatalog catalog = new FindingCatalog();

    FindingCatalogTest() throws Exception {
    }

    @Test
    void everyCheckIdOfTheModulesHasACatalogEntry() {
        Set<String> checkIds = new HashSet<>(HeadersAnalyzer.CHECK_IDS);
        checkIds.addAll(CookiesAnalyzer.CHECK_IDS);
        checkIds.addAll(com.websecscanner.scanner.tls.TestsslParser.CHECK_IDS);
        checkIds.addAll(com.websecscanner.scanner.email.EmailAnalyzer.CHECK_IDS);

        assertThat(catalog.all().keySet()).containsAll(checkIds);
    }

    @Test
    void entriesAreComplete() {
        assertThat(catalog.all().values()).allSatisfy(entry -> {
            assertThat(entry.title()).isNotBlank();
            assertThat(entry.remediation()).isNotEmpty();
            assertThat(entry.references()).isNotEmpty();
            if (entry.owasp() != null || entry.severity() != Severity.INFO) {
                assertThat(entry.owasp()).matches("A(0[1-9]|10):2025");
            }
        });
    }

    @Test
    void severityEmittedByTheModulesMatchesTheCatalog() {
        List<ModuleFinding> emitted = Stream.of(
                        "github.txt", "example-com.txt", "php-net.txt", "uol.txt", "mercadolivre.txt", "google.txt",
                        "wikipedia.txt")
                .flatMap(f -> {
                    var headers = Fixtures.load("headers/" + f).headers();
                    return Stream.concat(
                            HeadersAnalyzer.analyze(URI.create("https://e.com/"), headers).stream(),
                            CookiesAnalyzer.analyze(URI.create("https://e.com/"), headers).stream());
                })
                .toList();
        var extra = Stream.concat(
                HeadersAnalyzer.analyze(URI.create("http://e.com/"), Fixtures.headers()).stream(),
                HeadersAnalyzer.analyzeHttpVariant(URI.create("http://e.com/"), 200).stream());
        Stream.concat(emitted.stream(), extra).forEach(f ->
                assertThat(f.severity()).as(f.checkId()).isEqualTo(catalog.find(f.checkId()).orElseThrow().severity()));
    }

    @Test
    void tlsSeveritiesMatchTheCatalog() throws Exception {
        for (String fixture : List.of("github_com.json", "expired_badssl_com.json", "wrong_host_badssl_com.json",
                "self-signed_badssl_com.json", "tls-v1-0_badssl_com_1010.json")) {
            for (ModuleFinding f : com.websecscanner.scanner.tls.TestsslParser.parse(
                    com.websecscanner.scanner.tls.TestsslParserTest.fixture(fixture))) {
                assertThat(f.severity()).as(f.checkId()).isEqualTo(catalog.find(f.checkId()).orElseThrow().severity());
            }
        }
    }

    @Test
    void emailSeveritiesMatchTheCatalog() throws Exception {
        List<ModuleFinding> emitted = new java.util.ArrayList<>();
        for (String domain : FixtureDns.DOMAINS) {
            emitted.addAll(EmailAnalyzer.analyze(domain, FixtureDns.load(domain)));
        }
        for (String spf : List.of("v=spf1 +all", "v=spf1 mx ?all", "v=spf1 a a a a a a mx mx mx mx mx -all")) {
            emitted.addAll(EmailAnalyzer.analyze("e.com", new FixtureDns(Map.of("e.com", List.of(spf),
                    "_dmarc.e.com", List.of("v=DMARC1; p=bogus")))));
        }
        emitted.addAll(EmailAnalyzer.analyze("e.com",
                new FixtureDns(Map.of("e.com", List.of("v=spf1 -all", "v=spf1 mx -all")))));
        assertThat(emitted).extracting(ModuleFinding::checkId).containsAll(EmailAnalyzer.CHECK_IDS);
        emitted.forEach(f ->
                assertThat(f.severity()).as(f.checkId()).isEqualTo(catalog.find(f.checkId()).orElseThrow().severity()));
    }

    @Test
    void remediationKeepsTheYamlOrder() {
        assertThat(catalog.find(HeadersAnalyzer.HSTS_MISSING).orElseThrow().remediation().keySet())
                .containsExactly("nginx", "apache", "spring", "express");
    }

    @Test
    void owaspCategoryComesFromTheCatalog() {
        assertThat(catalog.owaspCategory(HeadersAnalyzer.HSTS_MISSING)).isEqualTo("A02:2025");
        assertThat(catalog.owaspCategory("nao.existe")).isNull();
    }

    @Test
    void everyEntryHasEnglishTextsAndKeepsThePortugueseOnes() {
        CatalogEntry en = catalog.find("headers.hsts-missing").orElseThrow();
        CatalogEntry pt = catalog.find("headers.hsts-missing", com.websecscanner.i18n.Languages.PORTUGUESE).orElseThrow();
        org.assertj.core.api.Assertions.assertThat(en.title()).isEqualTo("HSTS header missing");
        org.assertj.core.api.Assertions.assertThat(pt.title()).isEqualTo("Cabeçalho HSTS ausente");
        org.assertj.core.api.Assertions.assertThat(en.severity()).isEqualTo(pt.severity());
        org.assertj.core.api.Assertions.assertThat(en.references()).isEqualTo(pt.references());
        CatalogEntry spf = catalog.find("email.spf-missing").orElseThrow();
        org.assertj.core.api.Assertions.assertThat(spf.remediation().get("sem-email")).startsWith("If the domain sends no email");
    }
}
