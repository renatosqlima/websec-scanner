package com.websecscanner.scanner;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import org.junit.jupiter.api.Test;

class ScriptExtractorTest {

    private static final URI PAGE = URI.create("https://loja.exemplo.com/produtos/");

    @Test
    void resolvesRelativeAndProtocolRelativeSources() {
        String html = """
                <html><head>
                <script src="/static/jquery-1.8.1.min.js"></script>
                <script src="js/app.js?v=3#frag"></script>
                <script src="//cdn.exemplo.net/angular.js"></script>
                <script type="module" src="https://cdn.exemplo.net/mod.js"></script>
                <script src="/static/jquery-1.8.1.min.js"></script>
                </head></html>
                """;

        var scripts = ScriptExtractor.extract(html, PAGE);

        assertThat(scripts.external()).extracting(URI::toString).containsExactly(
                "https://loja.exemplo.com/static/jquery-1.8.1.min.js",
                "https://loja.exemplo.com/produtos/js/app.js?v=3",
                "https://cdn.exemplo.net/angular.js",
                "https://cdn.exemplo.net/mod.js");
    }

    @Test
    void skipsDataBlocksAndOtherSchemes() {
        String big = "/*! jQuery v1.8.1 */" + "x".repeat(300);
        String html = "<script type=\"application/ld+json\">{\"@type\":\"Org\"}</script>"
                + "<script type=\"text/template\" src=\"/tpl.js\"></script>"
                + "<script src=\"data:text/javascript,alert(1)\"></script>"
                + "<script src=\"javascript:void(0)\"></script>"
                + "<script>gtag('js', new Date());</script>"
                + "<script>" + big + "</script>";

        var scripts = ScriptExtractor.extract(html, PAGE);

        assertThat(scripts.external()).isEmpty();
        assertThat(scripts.inline()).containsExactly("gtag('js', new Date());", big);
    }

    @Test
    void capsTheNumberOfScripts() {
        StringBuilder html = new StringBuilder();
        for (int i = 0; i < 50; i++) {
            html.append("<script src=\"/s").append(i).append(".js\"></script>");
        }
        assertThat(ScriptExtractor.extract(html.toString(), PAGE).external()).hasSize(ScriptExtractor.MAX_EXTERNAL);
    }
}
