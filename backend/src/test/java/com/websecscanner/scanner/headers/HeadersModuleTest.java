package com.websecscanner.scanner.headers;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class HeadersModuleTest {

    private final HeadersModule module = new HeadersModule();

    private ScanContext ctx(String finalUrl, String httpVariantUrl) {
        var main = Fixtures.response(finalUrl, 200, Fixtures.load("headers/github.txt").headers());
        var http = httpVariantUrl == null ? null : Fixtures.response(httpVariantUrl, 200, Fixtures.headers());
        return new ScanContext(UUID.randomUUID(), ScanType.PASSIVE, main.target(), Fixtures.page(main, http));
    }

    @Test
    void flagsHttpThatDoesNotRedirect() throws Exception {
        assertThat(module.scan(ctx("https://github.com/", "http://github.com/")))
                .extracting(ModuleFinding::checkId).contains(HeadersAnalyzer.HTTPS_REDIRECT_MISSING);
    }

    @Test
    void acceptsHttpRedirectingToHttpsOrNotServed() throws Exception {
        assertThat(module.scan(ctx("https://github.com/", "https://github.com/")))
                .extracting(ModuleFinding::checkId).doesNotContain(HeadersAnalyzer.HTTPS_REDIRECT_MISSING);
        assertThat(module.scan(ctx("https://github.com/", null)))
                .extracting(ModuleFinding::checkId).doesNotContain(HeadersAnalyzer.HTTPS_REDIRECT_MISSING);
    }
}
