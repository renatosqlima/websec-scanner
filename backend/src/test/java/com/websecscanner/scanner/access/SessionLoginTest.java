package com.websecscanner.scanner.access;

import com.websecscanner.i18n.TestMessages;
import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.websecscanner.config.ScannerProperties;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.TargetGuard;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/** Logins protected by CSRF tokens, the way common frameworks do them. */
class SessionLoginTest {

    private HttpServer server;
    private String base;
    private TargetGuard guard;
    private SessionLogin login;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        base = "http://localhost:" + server.getAddress().getPort();
        // Classic form (Django/Rails/Spring MVC style): a pre-session cookie bound to a hidden token.
        server.createContext("/entrar", ex -> {
            if (ex.getRequestMethod().equals("GET")) {
                ex.getResponseHeaders().add("Set-Cookie", "PRESESSION=pre-123; Path=/; HttpOnly");
                ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
                send(ex, 200, """
                        <form id="busca" action="/busca"><input type="hidden" name="q" value="x"></form>
                        <form method="post" action="/entrar">
                          <input type="hidden" name="_csrf" value="tok-abc">
                          <input name="usuario"><input type="password" name="senha">
                        </form>""");
                return;
            }
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String cookie = String.valueOf(ex.getRequestHeaders().getFirst("Cookie"));
            if (!body.equals("_csrf=tok-abc&usuario=ana&senha=s%26nha") || !cookie.equals("PRESESSION=pre-123")) {
                send(ex, 403, "csrf");
                return;
            }
            ex.getResponseHeaders().add("Set-Cookie", "SESSION=sess-456; Path=/; HttpOnly");
            ex.getResponseHeaders().add("Location", "/conta");
            send(ex, 302, "");
        });
        // SPA API (Angular / Spring csrf.spa()): XSRF-TOKEN cookie echoed in a header.
        server.createContext("/api/login", ex -> {
            if (ex.getRequestMethod().equals("GET")) {
                ex.getResponseHeaders().add("Set-Cookie", "XSRF-TOKEN=a%2Bb; Path=/");
                send(ex, 405, "");
                return;
            }
            boolean ok = "a+b".equals(ex.getRequestHeaders().getFirst("X-XSRF-TOKEN"))
                    && "XSRF-TOKEN=a%2Bb".equals(ex.getRequestHeaders().getFirst("Cookie"));
            if (ok) {
                ex.getResponseHeaders().add("Set-Cookie", "SESSION=api-789; Path=/");
            }
            send(ex, ok ? 200 : 403, "{}");
        });
        // Rails/Laravel: token in a meta tag.
        server.createContext("/meta/login", ex -> {
            if (ex.getRequestMethod().equals("GET")) {
                ex.getResponseHeaders().add("Content-Type", "text/html");
                send(ex, 200, "<head><meta name=\"csrf-token\" content=\"meta-tok\"></head>");
                return;
            }
            boolean ok = "meta-tok".equals(ex.getRequestHeaders().getFirst("X-CSRF-Token"));
            send(ex, ok ? 200 : 419, "{\"token\":\"bearer-1\"}");
        });
        server.start();
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        guard = new TargetGuard(host -> List.of(InetAddress.getLoopbackAddress()),
                new ScannerProperties(List.of("localhost:" + server.getAddress().getPort())), env);
        login = new SessionLogin(new GuardedHttpClient(guard));
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            ex.getResponseBody().write(bytes);
        }
        ex.close();
    }

    private SessionLogin.Session login(ScanCredentials.LoginType type, String path, String user, String pass,
            String tokenPath) throws Exception {
        var creds = new ScanCredentials(type, base + path, "usuario", "senha", tokenPath,
                new ScanCredentials.Account(user, pass), new ScanCredentials.Account("b", "y"), List.of());
        return login.login(guard.validate(base + path), creds, creds.accountA(), "A");
    }

    @Test
    void formLoginSendsTheHiddenTokenAndKeepsBothCookies() throws Exception {
        SessionLogin.Session session = login(ScanCredentials.LoginType.FORM, "/entrar", "ana", "s&nha", null);

        assertThat(session.headers()).containsEntry("Cookie", "PRESESSION=pre-123; SESSION=sess-456");
        assertThat(session.toString()).doesNotContain("sess-456");
    }

    @Test
    void jsonLoginEchoesTheXsrfCookieInAHeader() throws Exception {
        assertThat(login(ScanCredentials.LoginType.JSON, "/api/login", "ana", "x", null).headers())
                .containsEntry("Cookie", "XSRF-TOKEN=a%2Bb; SESSION=api-789");
    }

    @Test
    void metaTokenGoesInTheHeader() throws Exception {
        assertThat(login(ScanCredentials.LoginType.JSON, "/meta/login", "ana", "x", "token").headers())
                .containsEntry("Authorization", "Bearer bearer-1");
    }

    @Test
    void wrongPasswordStillFailsWithAUserMessage() {
        org.assertj.core.api.Assertions.assertThatThrownBy(
                () -> login(ScanCredentials.LoginType.FORM, "/entrar", "ana", "errada", null))
                .isInstanceOf(ScannerException.class)
                .extracting(e -> TestMessages.en(((ScannerException) e).userMessage())).asString().contains("HTTP 403");
    }
}
