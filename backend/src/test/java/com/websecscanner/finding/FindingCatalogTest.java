package com.websecscanner.finding;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.cookies.CookiesAnalyzer;
import com.websecscanner.scanner.headers.HeadersAnalyzer;
import java.net.URI;
import java.util.HashSet;
import java.util.List;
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

        assertThat(catalog.all().keySet()).containsAll(checkIds);
    }

    @Test
    void entriesAreComplete() {
        assertThat(catalog.all().values()).allSatisfy(entry -> {
            assertThat(entry.title()).isNotBlank();
            assertThat(entry.remediation()).isNotEmpty();
            assertThat(entry.references()).isNotEmpty();
            assertThat(entry.owasp()).matches("A(0[1-9]|10):2025");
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
    void owaspCategoryComesFromTheCatalog() {
        assertThat(catalog.owaspCategory(HeadersAnalyzer.HSTS_MISSING)).isEqualTo("A02:2025");
        assertThat(catalog.owaspCategory("nao.existe")).isNull();
    }
}
