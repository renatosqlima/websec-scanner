package com.websecscanner.scanner.safebrowsing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.security.ValidatedTarget;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class SafeBrowsingModuleTest {

    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private SafeBrowsingModule moduleAnswering(int status, String body, AtomicReference<String> query,
            AtomicReference<String> key) throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/v5/urls:search", exchange -> {
            query.set(URLDecoder.decode(exchange.getRequestURI().getRawQuery(), StandardCharsets.UTF_8));
            key.set(exchange.getRequestHeaders().getFirst("X-Goog-Api-Key"));
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v5/urls:search");
        return new SafeBrowsingModule("test-key", endpoint);
    }

    private static ScanContext context(String url) {
        URI uri = URI.create(url);
        return new ScanContext(UUID.randomUUID(), ScanType.PASSIVE,
                new ValidatedTarget(uri, uri.getHost(), 443, List.of()), null);
    }

    @Test
    void sendsThePageAndTheHomePageWithTheKeyInAHeader() throws Exception {
        AtomicReference<String> query = new AtomicReference<>();
        AtomicReference<String> key = new AtomicReference<>();
        SafeBrowsingModule module = moduleAnswering(200, SafeBrowsingParserTest.fixture("listed.json"), query, key);

        var findings = module.scan(context("https://loja.exemplo.com/produtos?id=1"));

        assertThat(findings).singleElement().extracting(f -> f.checkId()).isEqualTo("safe-browsing.listed");
        assertThat(query.get()).isEqualTo("urls=https://loja.exemplo.com/produtos?id=1&urls=https://loja.exemplo.com/");
        assertThat(key.get()).isEqualTo("test-key");
    }

    @Test
    void homePageIsSentOnce() {
        assertThat(SafeBrowsingModule.urlsToCheck(URI.create("https://exemplo.com/"))).containsExactly("https://exemplo.com/");
    }

    @Test
    void errorStatusIsAModuleErrorWithoutTheBody() throws Exception {
        SafeBrowsingModule module = moduleAnswering(403, "{\"error\":{\"message\":\"API key not valid\"}}",
                new AtomicReference<>(), new AtomicReference<>());

        assertThatThrownBy(() -> module.scan(context("https://exemplo.com/")))
                .isInstanceOf(ScannerException.class)
                .hasMessage("Safe Browsing respondeu HTTP 403");
    }

    @Test
    void moduleExistsOnlyWithAnApiKey() {
        ApplicationContextRunner worker = new ApplicationContextRunner()
                .withInitializer(ctx -> ctx.getEnvironment().setActiveProfiles("worker"))
                .withUserConfiguration(SafeBrowsingModule.class);

        worker.run(ctx -> assertThat(ctx).doesNotHaveBean(SafeBrowsingModule.class));
        worker.withPropertyValues("scanner.safe-browsing.api-key=k")
                .run(ctx -> assertThat(ctx).hasSingleBean(SafeBrowsingModule.class));
        worker.withPropertyValues("scanner.safe-browsing.api-key=k", "scanner.modules.safe-browsing.enabled=false")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(SafeBrowsingModule.class));
    }
}
