package com.websecscanner.scanner.access;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.websecscanner.config.ScannerProperties;
import com.websecscanner.finding.Severity;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.TargetGuard;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/**
 * An app whose JWT handling is broken the classic ways: HS256 with a tutorial secret, no expiry, the
 * password hash in the claims, and (optionally) a check that reads the claims without verifying.
 */
class AccessControlJwtTest {

    private HttpServer server;
    private String base;

    private AccessControlModule start(boolean verifiesSignature) throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        base = "http://localhost:" + server.getAddress().getPort();
        server.createContext("/login", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String user = body.contains("alice") ? "alice" : "bob";
            try {
                send(ex, 200, "{\"token\":\"" + JwtAnalyzerTest.hs256(
                        "{\"user\":\"" + user + "\",\"password\":\"5f4dcc3b5aa765d61d8327deb882cf99\",\"iat\":1700000000}",
                        "secret") + "\"}");
            } catch (Exception e) {
                throw new IOException(e);
            }
        });
        server.createContext("/api/me", ex -> {
            String auth = String.valueOf(ex.getRequestHeaders().getFirst("Authorization"));
            String[] parts = auth.replace("Bearer ", "").split("\\.", -1);
            boolean signed = parts.length == 3 && !parts[2].isEmpty();
            if (parts.length != 3 || (verifiesSignature && !signed)) {
                send(ex, 401, "{\"error\":\"login\"}");
                return;
            }
            String claims = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            String user = claims.contains("alice") ? "alice" : "bob";
            send(ex, 200, "{\"user\":\"" + user + "\",\"orders\":[\"pedido-" + user + "-1\",\"pedido-" + user + "-2\"]}");
        });
        server.start();
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        TargetGuard guard = new TargetGuard(host -> List.of(InetAddress.getLoopbackAddress()),
                new ScannerProperties(List.of("localhost:" + server.getAddress().getPort())), env);
        return new AccessControlModule(new GuardedHttpClient(guard), guard);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private List<ModuleFinding> scan(AccessControlModule module) throws Exception {
        TargetGuard guard = new TargetGuard(host -> List.of(InetAddress.getLoopbackAddress()),
                new ScannerProperties(List.of("localhost:" + server.getAddress().getPort())), testEnv());
        var creds = new ScanCredentials(ScanCredentials.LoginType.JSON, base + "/login", "email", "password", "token",
                new ScanCredentials.Account("alice", "x"), new ScanCredentials.Account("bob", "y"),
                List.of(base + "/api/me"));
        return module.scan(new ScanContext(UUID.randomUUID(), ScanType.ACTIVE, guard.validate(base + "/"), null,
                AuthContext.of(creds)));
    }

    private static MockEnvironment testEnv() {
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        return env;
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    @Test
    void reportsTheWeakTokenAndThatAnUnsignedCopyIsAccepted() throws Exception {
        List<ModuleFinding> findings = scan(start(false));

        assertThat(findings).extracting(ModuleFinding::checkId).containsExactlyInAnyOrder(
                JwtAnalyzer.WEAK_SECRET, JwtAnalyzer.LONG_LIVED, JwtAnalyzer.SENSITIVE_CLAIMS, JwtAnalyzer.NONE_ACCEPTED);
        ModuleFinding none = findings.stream().filter(f -> f.checkId().equals(JwtAnalyzer.NONE_ACCEPTED)).findFirst().orElseThrow();
        assertThat(none.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(none.evidence()).containsEntry("originalAlg", "HS256").containsEntry("unsignedTokenStatus", 200);
        assertThat(findings.toString()).doesNotContain("5f4dcc3b").doesNotContain("eyJ");
    }

    @Test
    void siteThatChecksTheSignatureOnlyGetsTheOfflineFindings() throws Exception {
        assertThat(scan(start(true))).extracting(ModuleFinding::checkId).containsExactlyInAnyOrder(
                JwtAnalyzer.WEAK_SECRET, JwtAnalyzer.LONG_LIVED, JwtAnalyzer.SENSITIVE_CLAIMS);
    }
}
