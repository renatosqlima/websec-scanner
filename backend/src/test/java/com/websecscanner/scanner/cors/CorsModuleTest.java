package com.websecscanner.scanner.cors;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import com.websecscanner.config.ScannerProperties;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.access.AuthContext;
import com.websecscanner.scanner.access.ScanCredentials;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.TargetGuard;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class CorsModuleTest {

    private HttpServer server;
    private String base;
    private TargetGuard guard;
    private final List<String> origins = Collections.synchronizedList(new ArrayList<>());

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        base = "http://localhost:" + server.getAddress().getPort();
        // "/" trusts nobody; /api/me reflects any origin with cookies; /api/open reflects without them
        server.createContext("/", ex -> {
            String origin = ex.getRequestHeaders().getFirst("Origin");
            origins.add(ex.getRequestURI().getPath() + " " + origin);
            String path = ex.getRequestURI().getPath();
            if (path.equals("/api/me")) {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", origin);
                ex.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
            } else if (path.equals("/api/open")) {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", origin);
            } else {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        server.start();
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        guard = new TargetGuard(host -> List.of(InetAddress.getLoopbackAddress()),
                new ScannerProperties(List.of("localhost:" + server.getAddress().getPort())), env);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private List<ModuleFinding> scan(AuthContext auth) throws Exception {
        return new CorsModule(new GuardedHttpClient(guard), guard)
                .scan(new ScanContext(UUID.randomUUID(), ScanType.ACTIVE, guard.validate(base + "/"), null, auth));
    }

    @Test
    void scanUrlWithWildcardHasNoFinding() throws Exception {
        assertThat(scan(null)).isEmpty();
        // http target: no insecure-scheme probe
        assertThat(origins).containsExactly("/ https://websec-cors.example",
                "/ http://" + base.substring(7) + ".websec-cors.example", "/ null");
    }

    @Test
    void accountPagesAreProbedToo() throws Exception {
        var creds = new ScanCredentials(ScanCredentials.LoginType.JSON, base + "/login", "email", "password", null,
                new ScanCredentials.Account("a", "x"), new ScanCredentials.Account("b", "y"),
                List.of(base + "/api/me", base + "/api/open", "https://outro.exemplo.com/api/me"));

        List<ModuleFinding> findings = scan(AuthContext.of(creds));

        assertThat(findings).extracting(ModuleFinding::checkId, ModuleFinding::fingerprintKey).containsExactly(
                org.assertj.core.groups.Tuple.tuple(CorsAnalyzer.ANY_ORIGIN_CREDENTIALS, "/api/me"),
                org.assertj.core.groups.Tuple.tuple(CorsAnalyzer.NULL_ORIGIN_CREDENTIALS, "/api/me"),
                org.assertj.core.groups.Tuple.tuple(CorsAnalyzer.ANY_ORIGIN, "/api/open"));
        assertThat(findings.getFirst().evidence()).containsEntry("origin", "https://websec-cors.example")
                .containsEntry("allowCredentials", "true");
        assertThat(origins).noneMatch(o -> o.contains("outro.exemplo.com"));
    }
}
