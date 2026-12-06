package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.jayway.jsonpath.JsonPath;
import com.websecscanner.TestcontainersConfiguration;
import com.websecscanner.auth.AuthProvider;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.scanner.access.CredentialsSealer;
import com.websecscanner.scanner.access.ScanCredentials;
import com.websecscanner.security.HostResolver;
import com.websecscanner.target.Target;
import com.websecscanner.target.TargetRepository;
import com.websecscanner.target.VerificationMethod;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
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
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Creating an authenticated scan: rules, sealing, and that the credentials never come back or get stored. */
@SpringBootTest(properties = {"scanner.turnstile.enabled=false",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret",
        "scanner.credentials.key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="})
@AutoConfigureMockMvc
@ActiveProfiles("api")
@RecordApplicationEvents
@Import({TestcontainersConfiguration.class, AuthenticatedScanIntegrationTest.Fakes.class})
class AuthenticatedScanIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {
        @Bean
        @Primary
        HostResolver fakeResolver() {
            return host -> List.of(InetAddress.getByName("93.184.215.14"));
        }
    }

    private static final AtomicInteger nextUser = new AtomicInteger(9000);

    @Autowired
    MockMvcTester mvc;

    @Autowired
    UserAccounts accounts;

    @Autowired
    OAuthClients clients;

    @Autowired
    TargetRepository targets;

    @Autowired
    ScanRepository scans;

    @Autowired
    CredentialsSealer sealer;

    @Autowired
    ApplicationEvents events;

    private OAuth2LoginRequestPostProcessor alice;
    private OAuth2LoginRequestPostProcessor bob;
    private String host;

    @BeforeEach
    void setUp() {
        String a = String.valueOf(nextUser.incrementAndGet());
        String b = String.valueOf(nextUser.incrementAndGet());
        UUID aliceId = accounts.upsert(AuthProvider.GITHUB, a, null, "Alice").getId();
        accounts.upsert(AuthProvider.GITHUB, b, null, "Bob");
        alice = login(a);
        bob = login(b);
        host = "auth-" + UUID.randomUUID() + ".exemplo.com";
        Target t = new Target(aliceId, host, Instant.now());
        t.markVerified(VerificationMethod.DNS_TXT, Instant.now());
        targets.save(t);
    }

    private OAuth2LoginRequestPostProcessor login(String githubId) {
        return oauth2Login().clientRegistration(clients.findByRegistrationId("github")).oauth2User(new DefaultOAuth2User(
                AuthorityUtils.createAuthorityList("OAUTH2_USER"), Map.of("id", githubId), "id"));
    }

    private String body(String type, String accountB, String pageHost) {
        return """
                {"url":"https://%1$s/","type":"%2$s","authentication":{
                  "loginType":"JSON","loginUrl":"https://%1$s/rest/user/login","usernameField":"email",
                  "passwordField":"password","tokenPath":"authentication.token",
                  "accountA":{"username":"a@exemplo.com","password":"senha-secreta-a"},
                  "accountB":{"username":"%3$s","password":"senha-secreta-b"},
                  "urls":["https://%4$s/rest/basket/1","https://%1$s/rest/basket/1"]}}
                """.formatted(host, type, accountB, pageHost);
    }

    private MvcTestResult create(OAuth2LoginRequestPostProcessor user, String json) {
        return mvc.post().uri("/api/scans").with(user).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content(json).exchange();
    }

    @Test
    void credentialsTravelSealedAndAreNeverStoredOrReturned() throws Exception {
        MvcTestResult result = create(alice, body("ACTIVE", "b@exemplo.com", host));

        assertThat(result).hasStatus(202);
        String json = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(json).doesNotContain("senha-secreta").doesNotContain("a@exemplo.com");
        assertThat((Boolean) JsonPath.read(json, "$.authenticated")).isTrue();
        UUID id = UUID.fromString(JsonPath.read(json, "$.id"));
        assertThat(scans.findById(id).orElseThrow().isAuthenticated()).isTrue();

        ScanRequestedMessage message = events.stream(ScanRequestedMessage.class)
                .filter(m -> m.scanId().equals(id)).findFirst().orElseThrow();
        assertThat(message.sealedCredentials()).doesNotContain("senha").isNotBlank();
        assertThat(message.toString()).doesNotContain(message.sealedCredentials());
        ScanCredentials opened = sealer.open(id, message.sealedCredentials());
        assertThat(opened.accountA().password()).isEqualTo("senha-secreta-a");
        assertThat(opened.urls()).containsExactly("https://" + host + "/rest/basket/1"); // normalized, deduplicated
        assertThat(opened.tokenPath()).isEqualTo("authentication.token");
    }

    @Test
    void onlyRunsWithTheActiveScan() {
        assertThat(create(alice, body("PASSIVE", "b@exemplo.com", host))).hasStatus(422).bodyJson()
                .extractingPath("$.reason").isEqualTo("ACTIVE_REQUIRED");
    }

    @Test
    void everyUrlMustBeOnTheScannedHost() {
        assertThat(create(alice, body("ACTIVE", "b@exemplo.com", "outro.exemplo.com"))).hasStatus(422).bodyJson()
                .extractingPath("$.reason").isEqualTo("OTHER_HOST");
    }

    @Test
    void accountsMustDiffer() {
        assertThat(create(alice, body("ACTIVE", "A@exemplo.com", host))).hasStatus(422).bodyJson()
                .extractingPath("$.reason").isEqualTo("SAME_ACCOUNT");
    }

    @Test
    void incompleteAuthenticationIsABadRequest() {
        assertThat(create(alice, body("ACTIVE", "b@exemplo.com", host).replace("\"senha-secreta-b\"", "\"\"")))
                .hasStatus(400);
    }

    @Test
    void anotherUserCannotRunItOnAliceVerifiedSite() {
        assertThat(create(bob, body("ACTIVE", "b@exemplo.com", host))).hasStatus(403).bodyJson()
                .extractingPath("$.reason").isEqualTo("DOMAIN_NOT_VERIFIED");
        assertThat(mvc.post().uri("/api/scans").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content(body("ACTIVE", "b@exemplo.com", host))).hasStatus(403).bodyJson()
                .extractingPath("$.reason").isEqualTo("LOGIN_REQUIRED");
    }
}
