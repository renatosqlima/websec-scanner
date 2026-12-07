package com.websecscanner.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.websecscanner.TestcontainersConfiguration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.OAuth2LoginRequestPostProcessor;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;

@SpringBootTest(properties = {"scanner.modules.tls.enabled=false", "scanner.modules.email.enabled=false", "scanner.modules.dns.enabled=false",
        "scanner.modules.subdomains.enabled=false", "scanner.modules.security-txt.enabled=false",
        "scanner.modules.waf.enabled=false", "scanner.modules.zone-transfer.enabled=false",
        "scanner.turnstile.enabled=false",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker"})
@Import(TestcontainersConfiguration.class)
class AuthIntegrationTest {

    @Autowired
    MockMvcTester mvc;

    @Autowired
    UserAccounts accounts;

    @Autowired
    OAuthClients clients;

    /** A GitHub login as Spring builds it after the OAuth2 callback. */
    private OAuth2LoginRequestPostProcessor githubLogin(String githubId) {
        ClientRegistration github = clients.findByRegistrationId("github");
        return oauth2Login().clientRegistration(github).oauth2User(new DefaultOAuth2User(
                AuthorityUtils.createAuthorityList("OAUTH2_USER"),
                Map.of("id", githubId, "login", "dev" + githubId), "id"));
    }

    @Test
    void anonymousMeIsEmpty() {
        assertThat(mvc.get().uri("/api/me")).hasStatus(204);
    }

    @Test
    void loggedInMeReturnsTheStoredUser() {
        AppUser user = accounts.upsert(AuthProvider.GITHUB, "1001", "dev@exemplo.com", "Dev");

        var body = assertThat(mvc.get().uri("/api/me").with(githubLogin("1001"))).hasStatusOk().bodyJson();
        body.extractingPath("$.id").isEqualTo(user.getId().toString());
        body.extractingPath("$.provider").isEqualTo("GitHub");
        body.extractingPath("$.email").isEqualTo("dev@exemplo.com");
    }

    @Test
    void upsertKeepsOneUserPerProviderAccountAndUpdatesTheProfile() {
        AppUser first = accounts.upsert(AuthProvider.GITHUB, "2002", null, "Antes");
        AppUser again = accounts.upsert(AuthProvider.GITHUB, "2002", "novo@exemplo.com", "Depois");
        AppUser google = accounts.upsert(AuthProvider.GOOGLE, "2002", null, "Outro");

        assertThat(again.getId()).isEqualTo(first.getId());
        assertThat(again.getName()).isEqualTo("Depois");
        assertThat(google.getId()).isNotEqualTo(first.getId());
    }

    @Test
    void listsOnlyConfiguredProviders() {
        var body = assertThat(mvc.get().uri("/api/auth/providers")).hasStatusOk().bodyJson();
        body.extractingPath("$.length()").isEqualTo(1);
        body.extractingPath("$[0].id").isEqualTo("github");
        body.extractingPath("$[0].loginUrl").isEqualTo("/oauth2/authorization/github");
    }

    @Test
    void loginStartsAtGithub() {
        var result = mvc.get().uri("/oauth2/authorization/github").exchange();
        assertThat(result).hasStatus(302);
        assertThat(result.getResponse().getHeader("Location"))
                .startsWith("https://github.com/login/oauth/authorize")
                .contains("client_id=github-client")
                .contains("state=");
    }

    @Test
    void privateApiNeedsLoginAndAnswersJsonInTheRequestLanguage() {
        var result = mvc.get().uri("/api/targets").exchange();
        assertThat(result).hasStatus(401);
        assertThat(result).bodyJson().extractingPath("$.detail").asString().contains("Log in");
        var pt = mvc.get().uri("/api/targets").header("Accept-Language", "pt-BR").exchange();
        assertThat(pt).hasStatus(401);
        assertThat(pt).bodyJson().extractingPath("$.detail").asString().contains("Entre com sua conta");
    }

    @Test
    void pathsOutsideTheApiAreDenied() {
        assertThat(mvc.get().uri("/qualquer-coisa")).hasStatus(401);
        assertThat(mvc.get().uri("/qualquer-coisa").with(githubLogin("3003"))).hasStatus(403);
    }

    @Test
    void postWithoutCsrfTokenIsRejected() {
        var result = mvc.post().uri("/api/scans").contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://exemplo.com/\"}").exchange();
        assertThat(result).hasStatus(403);
        assertThat(result).bodyJson().extractingPath("$.detail").asString().contains("Reload");
    }

    @Test
    void csrfCookieIsReadableByTheSpa() {
        var result = mvc.get().uri("/api/config").exchange();
        assertThat(result).hasStatusOk();
        assertThat(result).cookies().containsCookie("XSRF-TOKEN");
        assertThat(result.getResponse().getCookie("XSRF-TOKEN").isHttpOnly()).isFalse();
    }

    @Test
    void logoutEndsTheSession() {
        assertThat(mvc.post().uri("/api/auth/logout").with(githubLogin("4004")).with(csrf())).hasStatus(204);
    }
}
