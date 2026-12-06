package com.websecscanner.scanner.zap;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.websecscanner.config.ScannerProperties;
import com.websecscanner.finding.Severity;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.access.AuthContext;
import com.websecscanner.scanner.access.ScanCredentials;
import com.websecscanner.scanner.access.SessionLogin;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.TargetGuard;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/** The calls ZapModule makes to ZAP, against a fake ZAP API that also plays the target's login. */
class ZapModuleSessionTest {

    record Call(String name, Map<String, String> params) {
    }

    private final List<Call> calls = Collections.synchronizedList(new ArrayList<>());
    private HttpServer server;
    private String base;
    private TargetGuard guard;
    private ZapModule module;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        base = "http://localhost:" + server.getAddress().getPort();
        server.createContext("/login", ex -> send(ex, "{\"auth\":{\"token\":\"tok-alice-123456\"}}"));
        server.createContext("/JSON/", this::zap);
        server.start();
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        guard = new TargetGuard(host -> List.of(InetAddress.getLoopbackAddress()),
                new ScannerProperties(List.of("localhost:" + server.getAddress().getPort())), env);
        module = new ZapModule(new ZapClient(base, "k"), new GuardedHttpClient(guard), guard, false, 100);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void zap(HttpExchange ex) throws IOException {
        String[] path = ex.getRequestURI().getPath().split("/"); // "", JSON, component, type, name
        String name = path[2] + "/" + path[4];
        Map<String, String> params = new LinkedHashMap<>();
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        for (String pair : body.split("&")) {
            if (pair.contains("=")) {
                String[] kv = pair.split("=", 2);
                params.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
            }
        }
        calls.add(new Call(name, params));
        send(ex, switch (name) {
            case "context/newContext" -> "{\"contextId\":\"7\"}";
            case "spider/scan", "ascan/scan" -> "{\"scan\":\"0\"}";
            case "spider/status", "ascan/status" -> "{\"status\":\"100\"}";
            case "ascan/scanPolicyNames" -> "{\"scanPolicyNames\":[\"" + ZapModule.POLICY + "\"]}";
            case "replacer/rules" -> "{\"rules\":[{\"description\":\"websec-session-old-0\"},{\"description\":\"Remove CSP\"}]}";
            case "core/alerts" -> "{\"alerts\":[]}";
            default -> "{\"Result\":\"OK\"}";
        });
    }

    private static void send(HttpExchange ex, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(200, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    private ScanContext context(AuthContext auth) throws Exception {
        return new ScanContext(UUID.randomUUID(), ScanType.ACTIVE, guard.validate(base + "/"), null, auth);
    }

    private List<Call> named(String name) {
        return calls.stream().filter(c -> c.name().equals(name)).toList();
    }

    @Test
    void loggedInScanCarriesTheSessionOnlyWhereAllowedAndCleansUp() throws Exception {
        var creds = new ScanCredentials(ScanCredentials.LoginType.JSON, base + "/login", "email", "password",
                "auth.token", new ScanCredentials.Account("alice", "x"), new ScanCredentials.Account("bob", "y"),
                List.of(base + "/api/orders", base + "/account/logout", "https://outro.exemplo.com/x"));

        module.scan(context(AuthContext.of(creds)));

        assertThat(named("replacer/removeRule")).extracting(c -> c.params().get("description"))
                .contains("websec-session-old-0").doesNotContain("Remove CSP");
        List<Call> added = named("replacer/addRule");
        assertThat(added).hasSize(1);
        Map<String, String> rule = added.getFirst().params();
        assertThat(rule).containsEntry("matchType", "REQ_HEADER").containsEntry("matchString", "Authorization")
                .containsEntry("replacement", "Bearer tok-alice-123456").containsEntry("initiators", "2,3,6")
                .containsEntry("url", ZapModule.scopeRegex(base));
        // the rule it added is removed at the end, and exclusions are cleared
        assertThat(named("replacer/removeRule").getLast().params()).containsEntry("description", rule.get("description"));
        assertThat(calls.getLast().name()).isEqualTo("core/deleteSiteNode");
        assertThat(named("spider/clearExcludedFromScan")).hasSize(2);

        assertThat(named("spider/setOptionPostForm").getFirst().params()).containsEntry("Boolean", "false");
        assertThat(named("context/excludeFromContext").getFirst().params()).containsEntry("regex", ZapModule.riskyRegex(base));
        assertThat(named("spider/excludeFromScan")).hasSize(1);
        assertThat(named("ascan/excludeFromScan")).hasSize(1);
        // only the safe page of the scan's host is seeded
        assertThat(named("core/accessUrl")).extracting(c -> c.params().get("url")).containsExactly(base + "/api/orders");
    }

    @Test
    void scanWithoutCredentialsHasNoSessionRule() throws Exception {
        module.scan(context(null));

        assertThat(named("replacer/addRule")).isEmpty();
        assertThat(named("core/accessUrl")).isEmpty();
        assertThat(named("context/excludeFromContext")).isEmpty();
        assertThat(named("spider/setOptionPostForm").getFirst().params()).containsEntry("Boolean", "true");
    }

    @Test
    void failedLoginRunsLoggedOut() throws Exception {
        var creds = new ScanCredentials(ScanCredentials.LoginType.JSON, base + "/login", "email", "password",
                "missing.path", new ScanCredentials.Account("alice", "x"), new ScanCredentials.Account("bob", "y"),
                List.of(base + "/api/orders"));

        module.scan(context(AuthContext.of(creds)));

        assertThat(named("replacer/addRule")).isEmpty();
        assertThat(named("ascan/scan")).hasSize(1);
    }

    @Test
    void openApiOperationsAreSentToZapBeforeTheSpider() throws Exception {
        server.createContext("/v3/api-docs", ex -> send(ex, """
                {"openapi":"3.0.0","paths":{"/api/items/{id}":{"get":{},"delete":{}},
                 "/api/items":{"post":{"requestBody":{"content":{"application/json":{"schema":
                   {"properties":{"name":{"type":"string"}}}}}}}},"/api/logout":{"post":{}}}}"""));

        module.scan(context(null));

        assertThat(named("core/sendRequest")).extracting(c -> c.params().get("request").lines().findFirst().orElseThrow())
                .containsExactly("GET " + base + "/api/items/1 HTTP/1.1", "POST " + base + "/api/items HTTP/1.1");
        List<String> order = calls.stream().map(Call::name).toList();
        assertThat(order.lastIndexOf("core/sendRequest")).isLessThan(order.indexOf("spider/scan"));
    }

    @Test
    void riskyUrlsAreExcluded() {
        Pattern risky = Pattern.compile(ZapModule.riskyRegex("https://loja.exemplo.com"));
        assertThat(risky.matcher("https://loja.exemplo.com/logout").matches()).isTrue();
        assertThat(risky.matcher("https://loja.exemplo.com/api/Users/3?_method=DELETE").matches()).isTrue();
        assertThat(risky.matcher("https://loja.exemplo.com/minha-conta/alterar-senha").matches()).isTrue();
        assertThat(risky.matcher("https://loja.exemplo.com/rest/user/change-password?new=x").matches()).isTrue();
        assertThat(risky.matcher("https://loja.exemplo.com/Sign-Out").matches()).isTrue();
        assertThat(risky.matcher("https://loja.exemplo.com/api/orders").matches()).isFalse();
        assertThat(risky.matcher("https://loja.exemplo.com.evil.net/logout").matches()).isFalse();
    }

    @Test
    void sessionValuesAreMaskedInEvidence() {
        var finding = new ModuleFinding("zap.other", Severity.MEDIUM,
                Map.of("evidence", "Authorization: Bearer tok-alice-123456; sid=abcdef123456", "occurrences", 2), "x");
        var bearer = new SessionLogin.Session(Map.of("Authorization", "Bearer tok-alice-123456"));
        var cookie = new SessionLogin.Session(Map.of("Cookie", "sid=abcdef123456; lang=pt"));

        assertThat(ZapModule.redact(List.of(finding), bearer).getFirst().evidence().get("evidence"))
                .isEqualTo("Authorization: Bearer [sessão da conta A]; sid=abcdef123456");
        assertThat(ZapModule.redact(List.of(finding), cookie).getFirst().evidence())
                .containsEntry("evidence", "Authorization: Bearer tok-alice-123456; sid=[sessão da conta A]")
                .containsEntry("occurrences", 2);
    }
}
