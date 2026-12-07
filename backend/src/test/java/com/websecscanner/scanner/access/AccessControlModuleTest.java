package com.websecscanner.scanner.access;

import com.websecscanner.i18n.TestMessages;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.websecscanner.config.ScannerProperties;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.TargetGuard;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/**
 * A tiny app on a local server (allowlisted as in the {@code test} profile) with one page of each
 * kind: open to anyone, readable by any logged-in account (IDOR), and correctly personal.
 */
class AccessControlModuleTest {

    private HttpServer server;
    private String base;
    private AccessControlModule module;
    private TargetGuard guard;
    private final List<String> requests = new CopyOnWriteArrayList<>();

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        int port = server.getAddress().getPort();
        base = "http://localhost:" + port;
        server.createContext("/rest/login", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            requests.add(ex.getRequestMethod() + " /rest/login");
            String user = body.contains("alice") ? "alice" : body.contains("bob") ? "bob" : null;
            if (user == null || !body.contains("certa")) {
                send(ex, 401, "{\"error\":\"invalid\"}");
            } else if (ex.getRequestHeaders().getFirst("Content-Type").contains("json")) {
                send(ex, 200, "{\"authentication\":{\"token\":\"tok-" + user + "\"}}");
            } else {
                ex.getResponseHeaders().add("Set-Cookie", "sid=" + user + "; Path=/; HttpOnly");
                ex.getResponseHeaders().add("Location", "/conta");
                send(ex, 302, "");
            }
        });
        server.createContext("/api/orders/1", ex -> { // any logged-in account reads Alice's order
            String user = user(ex);
            send(ex, user == null ? 401 : 200, user == null ? "{\"error\":\"login\"}"
                    : "{\"id\":1,\"owner\":\"alice\",\"items\":[\"livro\",\"caneca\",\"camiseta\"],\"total\":120.5}");
        });
        server.createContext("/api/profile", ex -> { // personal: each account sees its own
            String user = user(ex);
            send(ex, user == null ? 401 : 200, user == null ? "{\"error\":\"login\"}"
                    : "{\"user\":\"" + user + "\",\"email\":\"" + user + "@exemplo.com\",\"phone\":\"" + user.hashCode() + "\"}");
        });
        server.createContext("/api/invoices/1", ex -> // no login needed at all
                send(ex, 200, "{\"invoice\":1,\"owner\":\"alice\",\"cpf\":\"000.000.000-00\",\"value\":120.5}"));
        server.createContext("/api/forbidden", ex -> send(ex, 403, "{\"error\":\"no\"}"));
        server.start();

        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        guard = new TargetGuard(host -> List.of(InetAddress.getLoopbackAddress()),
                new ScannerProperties(List.of("localhost:" + port)), env);
        module = new AccessControlModule(new GuardedHttpClient(guard), guard);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private String user(HttpExchange ex) {
        requests.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath());
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if (auth != null && auth.startsWith("Bearer tok-")) {
            return auth.substring("Bearer tok-".length());
        }
        String cookie = ex.getRequestHeaders().getFirst("Cookie");
        return cookie != null && cookie.startsWith("sid=") ? cookie.substring(4) : null;
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            ex.getResponseBody().write(bytes);
        }
        ex.close();
    }

    private ScanContext ctx(AuthContext auth) {
        return new ScanContext(UUID.randomUUID(), ScanType.ACTIVE, guard.validate(base + "/"), null, auth);
    }

    private ScanCredentials creds(ScanCredentials.LoginType type, String tokenPath, String passwordB, String... paths) {
        return new ScanCredentials(type, base + "/rest/login", "email", "password", tokenPath,
                new ScanCredentials.Account("alice", "certa"), new ScanCredentials.Account("bob", passwordB),
                java.util.Arrays.stream(paths).map(p -> base + p).toList());
    }

    private static final String[] PAGES = {"/api/orders/1", "/api/profile", "/api/invoices/1", "/api/forbidden"};

    @Test
    void jsonLoginWithTokenFindsTheOpenPageAndTheIdor() throws Exception {
        List<ModuleFinding> findings = module.scan(ctx(AuthContext.of(
                creds(ScanCredentials.LoginType.JSON, "authentication.token", "certa", PAGES))));

        assertThat(findings).extracting(ModuleFinding::checkId, ModuleFinding::fingerprintKey).containsExactly(
                org.assertj.core.groups.Tuple.tuple(AccessControlModule.OTHER_ACCOUNT, "/api/orders/1"),
                org.assertj.core.groups.Tuple.tuple(AccessControlModule.UNAUTHENTICATED, "/api/invoices/1"));
        Map<String, Object> evidence = findings.get(0).evidence();
        assertThat(evidence).containsEntry("accountAStatus", 200).containsEntry("accountBStatus", 200)
                .containsEntry("similarity", 1.0);
        assertThat(evidence.toString()).doesNotContain("livro").doesNotContain("certa").doesNotContain("tok-");
        assertThat(requests).allMatch(r -> r.startsWith("GET ") || r.equals("POST /rest/login"));
    }

    @Test
    void formLoginUsesTheSessionCookieAndDoesNotFollowTheRedirect() throws Exception {
        List<ModuleFinding> findings = module.scan(ctx(AuthContext.of(
                creds(ScanCredentials.LoginType.FORM, null, "certa", PAGES))));

        assertThat(findings).extracting(ModuleFinding::checkId)
                .containsExactly(AccessControlModule.OTHER_ACCOUNT, AccessControlModule.UNAUTHENTICATED);
        assertThat(requests).doesNotContain("GET /conta");
    }

    @Test
    void failedLoginIsReportedToTheUser() {
        assertThatThrownBy(() -> module.scan(ctx(AuthContext.of(
                creds(ScanCredentials.LoginType.JSON, "authentication.token", "errada", PAGES)))))
                .isInstanceOf(ScannerException.class)
                .extracting(e -> TestMessages.pt(((ScannerException) e).userMessage()))
                .isEqualTo("Não foi possível entrar com a conta B (HTTP 401).");
    }

    @Test
    void missingTokenIsReportedToTheUser() {
        assertThatThrownBy(() -> module.scan(ctx(AuthContext.of(
                creds(ScanCredentials.LoginType.JSON, "data.token", "certa", PAGES)))))
                .extracting(e -> ((ScannerException) e).userMessage()).asString().contains("data.token");
    }

    @Test
    void pagesOfAnotherHostAreNeverRequested() {
        var other = new ScanCredentials(ScanCredentials.LoginType.JSON, base + "/rest/login", "email", "password",
                "authentication.token", new ScanCredentials.Account("alice", "certa"),
                new ScanCredentials.Account("bob", "certa"), List.of("http://localhost:1/api/orders/1"));

        assertThatThrownBy(() -> module.scan(ctx(AuthContext.of(other))))
                .extracting(e -> ((ScannerException) e).userMessage()).isNotNull();
        // only the login page itself (CSRF preflight) is read
        assertThat(requests).noneMatch(r -> r.startsWith("GET ") && !r.equals("GET /rest/login"));
    }

    @Test
    void pagesAccountACannotOpenMakeTheModuleFail() {
        assertThatThrownBy(() -> module.scan(ctx(AuthContext.of(
                creds(ScanCredentials.LoginType.JSON, "authentication.token", "certa", "/api/forbidden")))))
                .extracting(e -> TestMessages.en(((ScannerException) e).userMessage())).asString().contains("Account A");
    }

    @Test
    void credentialsThatCouldNotBeOpenedBecomeTheModuleError() {
        assertThatThrownBy(() -> module.scan(ctx(AuthContext.failed("As credenciais expiraram."))))
                .extracting(e -> ((ScannerException) e).userMessage()).isEqualTo("As credenciais expiraram.");
        assertThat(requests).isEmpty();
    }

    @Test
    void runsOnlyOnActiveScansWithCredentials() {
        assertThat(module.supportedTypes()).containsExactly(ScanType.ACTIVE);
        assertThat(module.appliesTo(ctx(null))).isFalse();
        assertThat(module.appliesTo(ctx(AuthContext.failed("x")))).isTrue();
    }
}
