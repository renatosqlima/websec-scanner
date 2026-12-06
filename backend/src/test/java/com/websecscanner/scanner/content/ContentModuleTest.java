package com.websecscanner.scanner.content;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ScanContext;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ContentModuleTest {

    private static final String HTML = "<script src='https://cdn.outro.com/lib.js'></script><img src='http://outro.com/a.png'>";

    private static ScanContext ctx(String... headers) {
        var main = Fixtures.response("https://loja.com/", 200, Fixtures.headers(headers), HTML);
        return new ScanContext(UUID.randomUUID(), ScanType.PASSIVE, main.target(), Fixtures.page(main, null));
    }

    @Test
    void readsTheHtmlPage() throws Exception {
        assertThat(new ContentModule().scan(ctx("Content-Type", "text/html; charset=utf-8")))
                .extracting(f -> f.checkId())
                .containsExactly(ContentAnalyzer.SCRIPT_WITHOUT_SRI, ContentAnalyzer.MIXED_PASSIVE);
    }

    @Test
    void cspUpgradeHeaderSilencesMixedContent() throws Exception {
        assertThat(new ContentModule().scan(ctx("Content-Type", "text/html",
                "Content-Security-Policy", "default-src 'self'; upgrade-insecure-requests")))
                .extracting(f -> f.checkId()).containsExactly(ContentAnalyzer.SCRIPT_WITHOUT_SRI);
    }

    @Test
    void ignoresNonHtml() throws Exception {
        assertThat(new ContentModule().scan(ctx("Content-Type", "application/json"))).isEmpty();
    }
}
