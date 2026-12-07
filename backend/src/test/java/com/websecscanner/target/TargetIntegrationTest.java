package com.websecscanner.target;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.jayway.jsonpath.JsonPath;
import com.websecscanner.TestcontainersConfiguration;
import com.websecscanner.auth.AuthProvider;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.scanner.email.TxtLookup;
import com.websecscanner.security.HostResolver;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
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

/** Targets API: ownership, verification and isolation between users. */
@SpringBootTest(properties = {"scanner.modules.tls.enabled=false", "scanner.modules.email.enabled=false", "scanner.modules.dns.enabled=false",
        "scanner.modules.subdomains.enabled=false", "scanner.modules.security-txt.enabled=false",
        "scanner.modules.waf.enabled=false", "scanner.modules.zone-transfer.enabled=false",
        "scanner.turnstile.enabled=false",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker"})
@Import({TestcontainersConfiguration.class, TargetIntegrationTest.Fakes.class})
class TargetIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {

        static final Map<String, List<String>> txt = new HashMap<>();

        @Bean
        @Primary
        HostResolver fakeResolver() {
            return host -> switch (host) {
                case "interno.exemplo.com" -> List.of(InetAddress.getByName("10.0.0.8"));
                default -> {
                    if (host.endsWith("exemplo.com")) {
                        yield List.of(InetAddress.getByName("93.184.215.14"));
                    }
                    throw new UnknownHostException(host);
                }
            };
        }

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

    private OAuth2LoginRequestPostProcessor alice;
    private OAuth2LoginRequestPostProcessor bob;

    @BeforeEach
    void users() {
        alice = login("5001");
        bob = login("5002");
        Fakes.txt.clear();
    }

    private OAuth2LoginRequestPostProcessor login(String githubId) {
        accounts.upsert(AuthProvider.GITHUB, githubId, null, "user" + githubId);
        return oauth2Login().clientRegistration(clients.findByRegistrationId("github")).oauth2User(new DefaultOAuth2User(
                AuthorityUtils.createAuthorityList("OAUTH2_USER"), Map.of("id", githubId), "id"));
    }

    private MvcTestResult create(OAuth2LoginRequestPostProcessor user, String host) {
        return mvc.post().uri("/api/targets").with(user).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"host\":\"" + host + "\"}").exchange();
    }

    private static String json(MvcTestResult result, String path) {
        try {
            return JsonPath.read(result.getResponse().getContentAsString(StandardCharsets.UTF_8), path).toString();
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    private MvcTestResult verify(OAuth2LoginRequestPostProcessor user, String id, String method) {
        return mvc.post().uri("/api/targets/{id}/verify", id).with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"method\":\"" + method + "\"}").exchange();
    }

    @Test
    void createsNormalizedUnverifiedTargetWithInstructions() {
        MvcTestResult result = create(alice, "https://Loja.Exemplo.com/carrinho?x=1");
        assertThat(result).hasStatus(201);
        var body = assertThat(result).bodyJson();
        body.extractingPath("$.host").isEqualTo("loja.exemplo.com");
        body.extractingPath("$.verified").isEqualTo(false);
        body.extractingPath("$.instructions.dnsName").isEqualTo("_websec-verify.loja.exemplo.com");
        body.extractingPath("$.instructions.dnsValue").asString().startsWith("websec-verify=");
        body.extractingPath("$.instructions.fileUrl").isEqualTo("https://loja.exemplo.com/.well-known/websec-verify.txt");

        assertThat(create(alice, "loja.exemplo.com")).hasStatus(409);
    }

    @Test
    void rejectsInternalDomains() {
        var body = assertThat(create(alice, "interno.exemplo.com")).hasStatus(422).bodyJson();
        body.extractingPath("$.reason").isEqualTo("BLOCKED_ADDRESS");
    }

    @Test
    void verifiesWithTheDnsRecord() {
        MvcTestResult created = create(alice, "dns.exemplo.com");
        String id = json(created, "$.id");

        var failed = assertThat(verify(alice, id, "DNS_TXT")).hasStatus(422).bodyJson();
        failed.extractingPath("$.reason").isEqualTo("DNS_RECORD_NOT_FOUND");

        Fakes.txt.put("_websec-verify.dns.exemplo.com", List.of(json(created, "$.instructions.dnsValue")));
        var ok = assertThat(verify(alice, id, "DNS_TXT")).hasStatusOk().bodyJson();
        ok.extractingPath("$.verified").isEqualTo(true);
        ok.extractingPath("$.verificationMethod").isEqualTo("DNS_TXT");
    }

    @Test
    void usersNeverSeeEachOthersTargets() {
        String id = json(create(alice, "privado.exemplo.com"), "$.id");
        // Bob can register the same host: verification is per user.
        assertThat(create(bob, "privado.exemplo.com")).hasStatus(201);

        assertThat(mvc.get().uri("/api/targets/{id}", id).with(bob)).hasStatus(404);
        assertThat(verify(bob, id, "DNS_TXT")).hasStatus(404);
        assertThat(mvc.delete().uri("/api/targets/{id}", id).with(bob).with(csrf())).hasStatus(404);
        assertThat(mvc.get().uri("/api/targets").with(bob)).bodyJson()
                .extractingPath("$[*].id").asArray().doesNotContain(id);

        assertThat(mvc.get().uri("/api/targets/{id}", id).with(alice)).hasStatusOk();
        assertThat(mvc.delete().uri("/api/targets/{id}", id).with(alice).with(csrf())).hasStatus(204);
        assertThat(mvc.get().uri("/api/targets/{id}", id).with(alice)).hasStatus(404);
    }

    @Test
    void requiresLogin() {
        assertThat(mvc.get().uri("/api/targets")).hasStatus(401);
        assertThat(mvc.post().uri("/api/targets").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"host\":\"exemplo.com\"}")).hasStatus(401);
    }
}
