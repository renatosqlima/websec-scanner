package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.jayway.jsonpath.JsonPath;
import com.websecscanner.TestcontainersConfiguration;
import com.websecscanner.auth.AppUser;
import com.websecscanner.auth.AuthProvider;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.security.HostResolver;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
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

/** Scans of logged-in users: history, no Turnstile, and isolation between users and anonymous visitors. */
@SpringBootTest(properties = {"scanner.turnstile.site-key=site", "scanner.turnstile.secret-key=secret",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret"})
@AutoConfigureMockMvc
@ActiveProfiles("api") // no worker: scans stay PENDING, which is enough here
@Import({TestcontainersConfiguration.class, ScanIsolationIntegrationTest.Fakes.class})
class ScanIsolationIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {
        @Bean
        @Primary
        HostResolver fakeResolver() {
            return host -> List.of(InetAddress.getByName("93.184.215.14"));
        }
    }

    private static final AtomicInteger nextUser = new AtomicInteger(7000);

    @Autowired
    MockMvcTester mvc;

    @Autowired
    UserAccounts accounts;

    @Autowired
    OAuthClients clients;

    @Autowired
    ScanRepository scans;

    private OAuth2LoginRequestPostProcessor alice;
    private OAuth2LoginRequestPostProcessor bob;
    private UUID aliceId;

    @BeforeEach
    void users() {
        String a = String.valueOf(nextUser.incrementAndGet());
        String b = String.valueOf(nextUser.incrementAndGet());
        aliceId = accounts.upsert(AuthProvider.GITHUB, a, null, "Alice").getId();
        accounts.upsert(AuthProvider.GITHUB, b, null, "Bob");
        alice = login(a);
        bob = login(b);
    }

    private OAuth2LoginRequestPostProcessor login(String githubId) {
        return oauth2Login().clientRegistration(clients.findByRegistrationId("github")).oauth2User(new DefaultOAuth2User(
                AuthorityUtils.createAuthorityList("OAUTH2_USER"), Map.of("id", githubId), "id"));
    }

    private String createScan(OAuth2LoginRequestPostProcessor user, String url) {
        MvcTestResult result = mvc.post().uri("/api/scans").with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"url\":\"" + url + "\"}").exchange();
        assertThat(result).hasStatus(202);
        try {
            return JsonPath.read(result.getResponse().getContentAsString(StandardCharsets.UTF_8), "$.id");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void loggedInScanNeedsNoTurnstileAndGoesToTheHistory() {
        String id = createScan(alice, "https://loja.exemplo.com/");

        Scan scan = scans.findById(UUID.fromString(id)).orElseThrow();
        assertThat(scan.getOwnerId()).isEqualTo(aliceId);
        assertThat(scan.getExpiresAt()).isNull();

        var history = assertThat(mvc.get().uri("/api/scans").with(alice)).hasStatusOk().bodyJson();
        history.extractingPath("$[0].id").isEqualTo(id);
        history.extractingPath("$[0].host").isEqualTo("loja.exemplo.com");
        assertThat(mvc.get().uri("/api/scans/{id}", id).with(alice)).hasStatusOk();
    }

    @Test
    void otherUsersAndAnonymousVisitorsCannotReadAUsersScan() {
        String id = createScan(alice, "https://privado.exemplo.com/");

        assertThat(mvc.get().uri("/api/scans/{id}", id).with(bob)).hasStatus(404);
        assertThat(mvc.get().uri("/api/scans/{id}", id)).hasStatus(404);
        assertThat(mvc.get().uri("/api/scans").with(bob)).bodyJson()
                .extractingPath("$[*].id").asArray().doesNotContain(id);
    }

    @Test
    void historyNeedsLogin() {
        assertThat(mvc.get().uri("/api/scans")).hasStatus(401);
    }

    @Test
    void anonymousScansStayOutOfHistories() {
        UUID anonymous = scans.save(Scan.anonymous("https://exemplo.com/", "exemplo.com", ScanType.PASSIVE,
                java.time.Instant.now(), java.time.Instant.now().plusSeconds(3600))).getId();

        assertThat(mvc.get().uri("/api/scans").with(alice)).bodyJson()
                .extractingPath("$[*].id").asArray().doesNotContain(anonymous.toString());
        // Still reachable by its id, logged in or not.
        assertThat(mvc.get().uri("/api/scans/{id}", anonymous).with(alice)).hasStatusOk();
        assertThat(mvc.get().uri("/api/scans/{id}", anonymous)).hasStatusOk();
    }

    @Test
    void activeScanOnAnUnverifiedHostIsRefused() {
        assertThat(mvc.post().uri("/api/scans").with(alice).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://exemplo.com/\",\"type\":\"ACTIVE\"}")).hasStatus(403).bodyJson()
                .extractingPath("$.reason").isEqualTo("DOMAIN_NOT_VERIFIED");
    }
}
