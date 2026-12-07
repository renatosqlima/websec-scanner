package com.websecscanner.scanner.securitytxt;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.ModuleFinding;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Real /.well-known/security.txt files (and a 404 page) saved with curl. */
class SecurityTxtAnalyzerTest {

    private static final Instant NOW = Instant.parse("2026-12-06T12:00:00Z");
    private static final String URL = "https://example.com/.well-known/security.txt";

    private static String fixture(String name) throws IOException {
        try (InputStream in = SecurityTxtAnalyzerTest.class.getResourceAsStream("/fixtures/security-txt/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static List<ModuleFinding> analyze(String name, Instant now) throws IOException {
        return SecurityTxtAnalyzer.analyze(URL, 200, "text/plain; charset=utf-8", fixture(name), now);
    }

    @Test
    void completeFiles() throws IOException {
        assertThat(analyze("google.txt", NOW)).isEmpty(); // lowercase "z" is valid RFC 3339
        assertThat(analyze("securitytxt-org.txt", NOW)).isEmpty();
        assertThat(analyze("github.txt", NOW)).isEmpty();
    }

    @Test
    void expiresInHttpDateFormatIsInvalid() throws IOException {
        assertThat(analyze("juice-shop.txt", NOW)).singleElement().satisfies(f -> {
            assertThat(f.checkId()).isEqualTo(SecurityTxtAnalyzer.INCOMPLETE);
            assertThat(f.evidence()).containsEntry("invalidFields", List.of("Expires"))
                    .containsEntry("missingFields", List.of());
        });
    }

    @Test
    void expired() throws IOException {
        assertThat(analyze("github.txt", Instant.parse("2027-02-01T00:00:00Z"))).singleElement()
                .satisfies(f -> {
                    assertThat(f.checkId()).isEqualTo(SecurityTxtAnalyzer.EXPIRED);
                    assertThat(f.evidence()).containsEntry("expires", "2027-01-06T01:28:44z");
                });
    }

    @Test
    void missingFields() {
        assertThat(SecurityTxtAnalyzer.analyze(URL, 200, "text/plain", "# nothing here\n", NOW)).singleElement()
                .satisfies(f -> assertThat(f.evidence())
                        .containsEntry("missingFields", List.of("Contact", "Expires")));
    }

    @Test
    void notFoundOrHtmlCountsAsMissing() throws IOException {
        String notFound = fixture("example-com-404.html");
        assertThat(SecurityTxtAnalyzer.analyze(URL, 404, "text/html", notFound, NOW))
                .extracting(ModuleFinding::checkId).containsExactly(SecurityTxtAnalyzer.MISSING);
        // SPAs answer 200 with their index page for any path
        assertThat(SecurityTxtAnalyzer.analyze(URL, 200, "text/html; charset=UTF-8", notFound, NOW))
                .extracting(ModuleFinding::checkId).containsExactly(SecurityTxtAnalyzer.MISSING);
        assertThat(SecurityTxtAnalyzer.analyze(URL, 200, "text/plain", "<!DOCTYPE html><html></html>", NOW))
                .extracting(ModuleFinding::checkId).containsExactly(SecurityTxtAnalyzer.MISSING);
    }
}
