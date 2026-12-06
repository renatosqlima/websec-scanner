package com.websecscanner.scanner.content;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class ContentAnalyzerTest {

    private static String fixture(String name) throws IOException {
        try (InputStream in = ContentAnalyzerTest.class.getResourceAsStream("/fixtures/content/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static ModuleFinding only(List<ModuleFinding> findings, String checkId) {
        return findings.stream().filter(f -> f.checkId().equals(checkId)).findFirst().orElseThrow();
    }

    @Test
    void jqueryHomeLoadsItsCdnFromItsOwnSubdomain() throws IOException {
        // code.jquery.com is a subdomain of jquery.com: same site, no SRI finding
        assertThat(ContentAnalyzer.analyze(fixture("jquery.com.html"), URI.create("https://jquery.com/"), false)).isEmpty();
    }

    @Test
    void govBrLoadsCdnjsWithoutIntegrityAndHttpImages() throws IOException {
        List<ModuleFinding> findings = ContentAnalyzer.analyze(fixture("www.gov.br.html"),
                URI.create("https://www.gov.br/pt-br"), false);

        // barra.sistema.gov.br and vlibras.gov.br are gov.br subdomains; cdnjs is another site
        assertThat(findings).extracting(ModuleFinding::checkId).containsExactly(ContentAnalyzer.SCRIPT_WITHOUT_SRI,
                ContentAnalyzer.STYLE_WITHOUT_SRI, ContentAnalyzer.MIXED_PASSIVE);
        assertThat(only(findings, ContentAnalyzer.SCRIPT_WITHOUT_SRI).evidence().get("urls"))
                .isEqualTo(List.of("https://cdnjs.cloudflare.com/ajax/libs/Swiper/3.4.2/js/swiper.min.js"));
        assertThat(only(findings, ContentAnalyzer.SCRIPT_WITHOUT_SRI).severity()).isEqualTo(Severity.MEDIUM);
        assertThat((List<?>) only(findings, ContentAnalyzer.MIXED_PASSIVE).evidence().get("urls"))
                .isNotEmpty().hasSizeLessThanOrEqualTo(ContentAnalyzer.MAX_URLS)
                .allSatisfy(url -> assertThat(url.toString()).startsWith("http://"));

        // a CSP with upgrade-insecure-requests makes the browser fetch them over HTTPS
        assertThat(ContentAnalyzer.analyze(fixture("www.gov.br.html"), URI.create("https://www.gov.br/pt-br"), true))
                .extracting(ModuleFinding::checkId)
                .containsExactly(ContentAnalyzer.SCRIPT_WITHOUT_SRI, ContentAnalyzer.STYLE_WITHOUT_SRI);
    }

    @Test
    void mixedContentFormsAndSri() {
        String html = """
                <html><head>
                <link rel="stylesheet" href="https://cdn.outro.com/a.css">
                <link rel="stylesheet" href="https://cdn.outro.com/b.css" integrity="sha384-x" crossorigin="anonymous">
                <link rel="preconnect" href="https://cdn.outro.com">
                <script src="http://cdn.outro.com/lib.js"></script>
                <script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
                <script src="https://static.loja.com/app.js"></script>
                </head><body>
                <iframe src="http://video.outro.com/x"></iframe>
                <img src="http://img.outro.com/a.png">
                <form action="http://loja.com/busca"><input name="q"></form>
                <form action="/login" method="post"><input type="password" name="s"></form>
                </body></html>""";

        List<ModuleFinding> findings = ContentAnalyzer.analyze(html, URI.create("https://www.loja.com/"), false);

        assertThat(findings).extracting(ModuleFinding::checkId).containsExactly(ContentAnalyzer.SCRIPT_WITHOUT_SRI,
                ContentAnalyzer.STYLE_WITHOUT_SRI, ContentAnalyzer.MIXED_ACTIVE, ContentAnalyzer.MIXED_PASSIVE,
                ContentAnalyzer.FORM_INSECURE_ACTION);
        assertThat(only(findings, ContentAnalyzer.SCRIPT_WITHOUT_SRI).evidence().get("urls"))
                .isEqualTo(List.of("http://cdn.outro.com/lib.js"));
        assertThat(only(findings, ContentAnalyzer.STYLE_WITHOUT_SRI).evidence().get("urls"))
                .isEqualTo(List.of("https://cdn.outro.com/a.css"));
        assertThat(only(findings, ContentAnalyzer.MIXED_ACTIVE).evidence().get("urls"))
                .isEqualTo(List.of("http://cdn.outro.com/lib.js", "http://video.outro.com/x"));
        assertThat(only(findings, ContentAnalyzer.FORM_INSECURE_ACTION).evidence().get("urls"))
                .isEqualTo(List.of("http://loja.com/busca"));
    }

    @Test
    void passwordFormOnHttpPageOrPostingToHttp() {
        String login = "<form method=post><input type=password name=p></form>";
        assertThat(ContentAnalyzer.analyze(login, URI.create("http://loja.com/entrar"), false))
                .extracting(ModuleFinding::checkId, ModuleFinding::severity)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(ContentAnalyzer.PASSWORD_OVER_HTTP, Severity.HIGH));
        assertThat(ContentAnalyzer.analyze("<form action='http://loja.com/x'><input type=password></form>",
                URI.create("https://loja.com/"), false)).extracting(ModuleFinding::checkId)
                .containsExactly(ContentAnalyzer.PASSWORD_OVER_HTTP);
        assertThat(ContentAnalyzer.analyze(login, URI.create("https://loja.com/entrar"), false)).isEmpty();
    }

    @Test
    void sameSiteHosts() {
        assertThat(ContentAnalyzer.thirdParty("cdn.loja.com", "www.loja.com")).isFalse();
        assertThat(ContentAnalyzer.thirdParty("loja.com", "www.loja.com")).isFalse();
        assertThat(ContentAnalyzer.thirdParty("loja.com.evil.net", "www.loja.com")).isTrue();
        assertThat(ContentAnalyzer.thirdParty("xloja.com", "loja.com")).isTrue();
    }
}
