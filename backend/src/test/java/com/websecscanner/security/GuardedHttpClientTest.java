package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import com.websecscanner.config.ScannerProperties;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/**
 * Local HTTP server allowlisted as in the {@code test} profile; every redirect must still pass the
 * guard. "interno.exemplo.com" resolves to a private address and must never be requested.
 */
class GuardedHttpClientTest {

    private HttpServer server;
    private String base;
    private GuardedHttpClient client;
    private TargetGuard guard;
    private final AtomicInteger requests = new AtomicInteger();

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        int port = server.getAddress().getPort();
        base = "http://localhost:" + port;
        redirect("/to-same-host", base + "/ok");
        redirect("/to-relative", "/ok");
        redirect("/to-internal", "http://interno.exemplo.com/latest/meta-data/");
        redirect("/to-ip", "http://169.254.169.254/latest/meta-data/");
        redirect("/to-file", "file:///etc/passwd");
        redirect("/to-other-port", "http://localhost:1/");
        redirect("/loop", "/loop");
        server.createContext("/ok", exchange -> {
            requests.incrementAndGet();
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("X-Test", "1");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();

        var dns = new FakeResolver().with("localhost", "127.0.0.1").with("interno.exemplo.com", "10.0.0.5");
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        guard = new TargetGuard(dns, new ScannerProperties(List.of("localhost:" + port)), env);
        client = new GuardedHttpClient(guard);
    }

    private void redirect(String path, String location) {
        server.createContext(path, exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().add("Location", location);
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void followsRedirectsThatPassTheGuard() throws Exception {
        GuardedResponse response = client.get(guard.validate(base + "/to-same-host"));

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(new String(response.body(), StandardCharsets.UTF_8)).isEqualTo("ok");
        assertThat(response.headers().firstValue("X-Test")).contains("1");
        assertThat(response.target().uri()).hasToString(base + "/ok");
        assertThat(response.redirects()).extracting(Object::toString).containsExactly(base + "/to-same-host");
    }

    @Test
    void followsRelativeRedirects() throws Exception {
        assertThat(client.get(guard.validate(base + "/to-relative")).target().uri())
                .hasToString(base + "/ok");
    }

    @Test
    void stopsAtRedirectToHostResolvingToPrivateAddress() {
        assertRejected("/to-internal", RejectionReason.BLOCKED_ADDRESS);
    }

    @Test
    void stopsAtRedirectToMetadataIp() {
        assertRejected("/to-ip", RejectionReason.IP_LITERAL_NOT_ALLOWED);
    }

    @Test
    void stopsAtRedirectToOtherScheme() {
        assertRejected("/to-file", RejectionReason.UNSUPPORTED_SCHEME);
    }

    @Test
    void stopsAtRedirectToPortOutsideAllowlist() {
        assertRejected("/to-other-port", RejectionReason.INVALID_HOST);
    }

    @Test
    void stopsAfterTooManyRedirects() {
        assertRejected("/loop", RejectionReason.TOO_MANY_REDIRECTS);
        assertThat(requests.get()).isEqualTo(GuardedHttpClient.MAX_REDIRECTS + 1);
    }

    private void assertRejected(String path, RejectionReason reason) {
        assertThatThrownBy(() -> client.get(guard.validate(base + path)))
                .isInstanceOfSatisfying(TargetRejectedException.class,
                        e -> assertThat(e.reason()).isEqualTo(reason));
    }
}
