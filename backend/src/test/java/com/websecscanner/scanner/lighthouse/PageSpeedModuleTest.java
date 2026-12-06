package com.websecscanner.scanner.lighthouse;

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
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class PageSpeedModuleTest {

    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private PageSpeedModule moduleAnswering(int status, String body, AtomicReference<String> query,
            AtomicReference<String> key) throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/runPagespeed", exchange -> {
            query.set(exchange.getRequestURI().getRawQuery());
            key.set(exchange.getRequestHeaders().getFirst("X-Goog-Api-Key"));
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        return new PageSpeedModule("psi-key", URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/runPagespeed"));
    }

    private static ScanContext context(String url) {
        URI uri = URI.create(url);
        return new ScanContext(UUID.randomUUID(), ScanType.PASSIVE, new ValidatedTarget(uri, uri.getHost(), 443, List.of()), null);
    }

    @Test
    void asksForTheFourCategoriesOnMobileInPortuguese() throws Exception {
        AtomicReference<String> query = new AtomicReference<>();
        AtomicReference<String> key = new AtomicReference<>();
        PageSpeedModule module = moduleAnswering(200, LighthouseParserTest.fixture("example-com.json"), query, key);

        assertThat(module.scan(context("https://example.com/"))).singleElement()
                .extracting(f -> f.checkId()).isEqualTo("lighthouse.scores");
        assertThat(query.get()).isEqualTo("url=https%3A%2F%2Fexample.com%2F&category=PERFORMANCE&category=ACCESSIBILITY"
                + "&category=BEST_PRACTICES&category=SEO&strategy=MOBILE&locale=pt-BR");
        assertThat(key.get()).isEqualTo("psi-key");
    }

    @Test
    void quotaErrorIsAModuleError() throws Exception {
        PageSpeedModule module = moduleAnswering(429, "{\"error\":{}}", new AtomicReference<>(), new AtomicReference<>());

        assertThatThrownBy(() -> module.scan(context("https://example.com/")))
                .isInstanceOf(ScannerException.class).hasMessage("PageSpeed Insights respondeu HTTP 429");
    }

    @Test
    void moduleExistsOnlyWithAnApiKey() {
        ApplicationContextRunner worker = new ApplicationContextRunner()
                .withInitializer(ctx -> ctx.getEnvironment().setActiveProfiles("worker"))
                .withUserConfiguration(PageSpeedModule.class);

        worker.run(ctx -> assertThat(ctx).doesNotHaveBean(PageSpeedModule.class));
        worker.withPropertyValues("scanner.pagespeed.api-key=k")
                .run(ctx -> assertThat(ctx).hasSingleBean(PageSpeedModule.class));
    }
}
