package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.jayway.jsonpath.JsonPath;
import com.websecscanner.TestcontainersConfiguration;
import com.websecscanner.auth.AuthProvider;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.scanner.TargetPage;
import com.websecscanner.scanner.TargetPageFactory;
import com.websecscanner.scanner.access.AuthContext;
import com.websecscanner.scanner.email.TxtLookup;
import com.websecscanner.security.HostResolver;
import com.websecscanner.security.ValidatedTarget;
import com.websecscanner.target.TargetRepository;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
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

/** Active scans: only for the owner of a verified host, and the proof is checked again in the worker. */
@SpringBootTest(properties = {"scanner.modules.tls.enabled=false", "scanner.modules.email.enabled=false", "scanner.modules.dns.enabled=false",
        "scanner.modules.subdomains.enabled=false", "scanner.modules.security-txt.enabled=false",
        "scanner.modules.waf.enabled=false", "scanner.modules.zone-transfer.enabled=false",
        "scanner.modules.nuclei.enabled=false", "scanner.modules.zap.enabled=false",
        "scanner.modules.access-control.enabled=false",
        "scanner.credentials.key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "scanner.turnstile.enabled=false",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker"})
@Import({TestcontainersConfiguration.class, ActiveScanIntegrationTest.Fakes.class})
class ActiveScanIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {

        static final Map<String, List<String>> txt = new ConcurrentHashMap<>();
        static final AtomicInteger activeRuns = new AtomicInteger();
        static final Map<UUID, AuthContext> authSeen = new ConcurrentHashMap<>();

        @Bean
        @Primary
        HostResolver fakeResolver() {
            return host -> {
                if (host.endsWith("exemplo.com")) {
                    return List.of(InetAddress.getByName("93.184.215.14"));
                }
                throw new UnknownHostException(host);
            };
        }

        @Bean
        @Primary
        TxtLookup fakeTxt() {
            return name -> txt.getOrDefault(name, List.of());
        }

        @Bean
        @Primary
        TargetPageFactory fakePages() {
            return new TargetPageFactory(null, null) {
                @Override
                public TargetPage create(ValidatedTarget target) {
                    return Fixtures.page(Fixtures.response(target.uri().toString(), 200, Fixtures.headers()), null);
                }
            };
        }

        @Bean
        ScannerModule fakeActive() {
            return new ScannerModule() {
                @Override
                public String id() {
                    return "fake-active";
                }

                @Override
                public Set<ScanType> supportedTypes() {
                    return Set.of(ScanType.ACTIVE);
                }

                @Override
                public List<ModuleFinding> scan(ScanContext ctx) {
                    activeRuns.incrementAndGet();
                    return List.of(ModuleFinding.of("headers.csp-missing", Severity.HIGH, Map.of()));
                }
            };
        }

        /** Stands in for the access-control module: records what the worker handed over. */
        @Bean
        ScannerModule fakeAuthenticated() {
            return new ScannerModule() {
                @Override
                public String id() {
                    return "fake-auth";
                }

                @Override
                public Set<ScanType> supportedTypes() {
                    return Set.of(ScanType.ACTIVE);
                }

                @Override
                public boolean appliesTo(ScanContext ctx) {
                    return ctx.auth() != null;
                }

                @Override
                public List<ModuleFinding> scan(ScanContext ctx) {
                    authSeen.put(ctx.scanId(), ctx.auth());
                    return List.of();
                }
            };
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
    ScanRepository scans;

    @Autowired
    TargetRepository targets;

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

    private static String json(MvcTestResult result, String path) {
        try {
            return JsonPath.read(result.getResponse().getContentAsString(StandardCharsets.UTF_8), path).toString();
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Registers the host for the user and verifies it by DNS; returns the TXT name. */
    private String verifiedTarget(OAuth2LoginRequestPostProcessor user, String host) {
        MvcTestResult created = mvc.post().uri("/api/targets").with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"host\":\"" + host + "\"}").exchange();
        assertThat(created).hasStatus(201);
        String txtName = json(created, "$.instructions.dnsName");
        txt.put(txtName, List.of(json(created, "$.instructions.dnsValue")));
        assertThat(mvc.post().uri("/api/targets/{id}/verify", json(created, "$.id")).with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"method\":\"DNS_TXT\"}")).hasStatusOk();
        return txtName;
    }

    private static final Map<String, List<String>> txt = Fakes.txt;

    private MvcTestResult postActive(OAuth2LoginRequestPostProcessor user, String url) {
        var request = mvc.post().uri("/api/scans").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"" + url + "\",\"type\":\"ACTIVE\"}");
        return user == null ? request.exchange() : request.with(user).exchange();
    }

    private Scan awaitFinished(String id) {
        UUID scanId = UUID.fromString(id);
        await().atMost(Duration.ofSeconds(30)).until(() -> scans.findById(scanId).orElseThrow().getStatus().isFinished());
        return scans.findById(scanId).orElseThrow();
    }

    @Test
    void ownerOfAVerifiedHostRunsAnActiveScan() {
        verifiedTarget(alice, "ativo.exemplo.com");
        int before = Fakes.activeRuns.get();

        MvcTestResult result = postActive(alice, "https://ativo.exemplo.com/");
        assertThat(result).hasStatus(202);
        assertThat(result).bodyJson().extractingPath("$.type").isEqualTo("ACTIVE");

        Scan scan = awaitFinished(json(result, "$.id"));
        assertThat(scan.getStatus()).isEqualTo(ScanStatus.COMPLETED);
        assertThat(scan.getOwnerId()).isEqualTo(aliceId);
        assertThat(Fakes.activeRuns.get()).isGreaterThan(before);
    }

    @Test
    void activeScanNeedsLogin() {
        var body = assertThat(postActive(null, "https://ativo.exemplo.com/")).hasStatus(403).bodyJson();
        body.extractingPath("$.reason").isEqualTo("LOGIN_REQUIRED");
    }

    @Test
    void activeScanNeedsTheExactHostVerifiedByTheSameUser() {
        verifiedTarget(alice, "exato.exemplo.com");

        // Not registered at all.
        assertThat(postActive(alice, "https://outro.exemplo.com/")).hasStatus(403).bodyJson()
                .extractingPath("$.reason").isEqualTo("DOMAIN_NOT_VERIFIED");
        // www is another host.
        assertThat(postActive(alice, "https://www.exato.exemplo.com/")).hasStatus(403);
        // Alice's verification is worth nothing to Bob, even for the same host.
        assertThat(postActive(bob, "https://exato.exemplo.com/")).hasStatus(403);
        assertThat(mvc.post().uri("/api/targets").with(bob).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"host\":\"exato.exemplo.com\"}")).hasStatus(201);
        assertThat(postActive(bob, "https://exato.exemplo.com/")).hasStatus(403);
    }

    @Test
    void workerRefusesWhenTheProofWasRemovedAfterTheScanWasQueued() {
        String txtName = verifiedTarget(alice, "removido.exemplo.com");
        txt.remove(txtName); // the API still sees the stored flag; the worker checks DNS again
        int before = Fakes.activeRuns.get();

        MvcTestResult result = postActive(alice, "https://removido.exemplo.com/");
        assertThat(result).hasStatus(202);

        Scan scan = awaitFinished(json(result, "$.id"));
        assertThat(scan.getStatus()).isEqualTo(ScanStatus.FAILED);
        assertThat(scan.getModuleErrors()).containsKey("domain");
        assertThat(Fakes.activeRuns.get()).isEqualTo(before);
        assertThat(targets.findByOwnerIdAndHost(aliceId, "removido.exemplo.com").orElseThrow().isVerified()).isFalse();

        // Now the API refuses up front.
        assertThat(postActive(alice, "https://removido.exemplo.com/")).hasStatus(403);
    }

    @Test
    void workerOpensTheSealedCredentialsOnlyForAnAuthenticatedScan() {
        verifiedTarget(alice, "autenticado.exemplo.com");
        MvcTestResult result = mvc.post().uri("/api/scans").with(alice).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"url":"https://autenticado.exemplo.com/","type":"ACTIVE","authentication":{
                          "loginType":"FORM","loginUrl":"https://autenticado.exemplo.com/login",
                          "usernameField":"user","passwordField":"pass",
                          "accountA":{"username":"ana","password":"senha-a"},
                          "accountB":{"username":"bia","password":"senha-b"},
                          "urls":["https://autenticado.exemplo.com/pedidos/1"]}}
                        """).exchange();
        assertThat(result).hasStatus(202);
        UUID id = UUID.fromString(json(result, "$.id"));

        Scan scan = awaitFinished(id.toString());
        assertThat(scan.getStatus()).isEqualTo(ScanStatus.COMPLETED);
        assertThat(scan.getModuleErrors()).doesNotContainKey("fake-auth");
        AuthContext auth = Fakes.authSeen.get(id);
        assertThat(auth.problem()).isNull();
        assertThat(auth.credentials().accountB().password()).isEqualTo("senha-b");
        assertThat(auth.credentials().urls()).containsExactly("https://autenticado.exemplo.com/pedidos/1");

        // A plain active scan of the same site does not run it.
        Scan plain = awaitFinished(json(postActive(alice, "https://autenticado.exemplo.com/"), "$.id"));
        assertThat(Fakes.authSeen).doesNotContainKey(plain.getId());
    }
}
