package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.jayway.jsonpath.JsonPath;
import com.websecscanner.auth.AuthProvider;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.finding.Finding;
import com.websecscanner.finding.FindingRepository;
import com.websecscanner.scanner.email.TxtLookup;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.OAuth2LoginRequestPostProcessor;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/**
 * Full authenticated active scan of OWASP Juice Shop with the real tools (retire.js, Nuclei, ZAP) and
 * the access-control check with two of its demo accounts. Runs only
 * inside the test stack, where the tools, Postgres, RabbitMQ, ZAP and Juice Shop exist:
 *
 * <pre>docker compose -f docker-compose.test.yml --profile it up --build --exit-code-from backend-it</pre>
 *
 * The {@code test} profile allowlists the Juice Shop container (the only way past the TargetGuard
 * for a private address). Domain ownership is still checked: a fake DNS returns the user's token,
 * exactly as the real record would.
 */
@Tag("juice-shop")
@SpringBootTest(properties = {
        "scanner.test-allowlist=juice-shop,juice-shop:3000",
        "scanner.turnstile.enabled=false",
        "scanner.modules.email.enabled=false", // "juice-shop" has no public DNS
        "scanner.modules.dns.enabled=false",
        "scanner.modules.subdomains.enabled=false",
        "scanner.modules.zone-transfer.enabled=false",
        "scanner.credentials.key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker", "test"})
@Import(JuiceShopIntegrationTest.Fakes.class)
class JuiceShopIntegrationTest {

    static final String TARGET = "http://juice-shop:3000/";

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {

        static final Map<String, List<String>> txt = new ConcurrentHashMap<>();

        @Bean
        @Primary
        TxtLookup fakeTxt() {
            return name -> txt.getOrDefault(name, List.of());
        }
    }

    @Autowired
    MockMvcTester mvc;

    @Autowired
    UserAccounts accounts;

    @Autowired
    OAuthClients clients;

    @Autowired
    ScanRepository scans;

    @Autowired
    FindingRepository findings;

    private static String json(MvcTestResult result, String path) {
        try {
            return JsonPath.read(result.getResponse().getContentAsString(StandardCharsets.UTF_8), path).toString();
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void activeScanFindsJuiceShopProblems() {
        String githubId = "juice-" + UUID.randomUUID();
        accounts.upsert(AuthProvider.GITHUB, githubId, null, "Tester");
        OAuth2LoginRequestPostProcessor user = oauth2Login().clientRegistration(clients.findByRegistrationId("github"))
                .oauth2User(new DefaultOAuth2User(AuthorityUtils.createAuthorityList("OAUTH2_USER"),
                        Map.of("id", githubId), "id"));

        MvcTestResult target = mvc.post().uri("/api/targets").with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"host\":\"juice-shop\"}").exchange();
        assertThat(target).hasStatus(201);
        Fakes.txt.put(json(target, "$.instructions.dnsName"), List.of(json(target, "$.instructions.dnsValue")));
        assertThat(mvc.post().uri("/api/targets/{id}/verify", json(target, "$.id")).with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"method\":\"DNS_TXT\"}")).hasStatusOk();

        MvcTestResult created = mvc.post().uri("/api/scans").with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                // Authenticated: Juice Shop's own demo accounts. Any logged-in user reads any basket (IDOR).
                .content("""
                        {"url":"%1$s","type":"ACTIVE","authentication":{
                          "loginType":"JSON","loginUrl":"%1$srest/user/login",
                          "usernameField":"email","passwordField":"password","tokenPath":"authentication.token",
                          "accountA":{"username":"admin@juice-sh.op","password":"admin123"},
                          "accountB":{"username":"jim@juice-sh.op","password":"ncc-1701"},
                          "urls":["%1$srest/basket/1"]}}
                        """.formatted(TARGET)).exchange();
        assertThat(created).hasStatus(202);
        UUID id = UUID.fromString(json(created, "$.id"));

        await().atMost(Duration.ofMinutes(32)).pollInterval(Duration.ofSeconds(15))
                .until(() -> scans.findById(id).orElseThrow().getStatus().isFinished());

        Scan scan = scans.findById(id).orElseThrow();
        assertThat(scan.getStatus()).isEqualTo(ScanStatus.COMPLETED);
        // Every tool ran: no module failed or timed out.
        assertThat(scan.getModuleErrors()).isEmpty();

        Set<String> checkIds = findings.findByScanId(id).stream().map(Finding::getCheckId).collect(Collectors.toSet());
        assertThat(checkIds).contains(
                "headers.csp-missing",          // headers
                "nuclei.exposed-data",          // /metrics (Prometheus) and /api-docs
                "nuclei.technology",
                "zap.other",                    // CORS: Access-Control-Allow-Origin: *
                "access-control.other-account", // Jim reads the admin's basket
                "jwt.none-accepted",            // an alg "none" copy of the token still reads the basket
                "jwt.long-lived",               // no exp claim
                "jwt.sensitive-claims");        // the password hash rides in the token
    }
}
