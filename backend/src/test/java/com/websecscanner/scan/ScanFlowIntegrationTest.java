package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;

import com.websecscanner.TestcontainersConfiguration;
import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.TargetPage;
import com.websecscanner.scanner.TargetPageFactory;
import com.websecscanner.security.ValidatedTarget;
import com.websecscanner.security.HostResolver;
import com.websecscanner.security.turnstile.TurnstileVerifier;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** POST /api/scans -> queue -> worker -> GET status, with fake DNS and fake modules. */
// no testssl.sh nor real DNS queries in tests
@SpringBootTest(properties = {"scanner.modules.tls.enabled=false", "scanner.modules.email.enabled=false", "scanner.modules.dns.enabled=false",
        "scanner.modules.subdomains.enabled=false", "scanner.modules.security-txt.enabled=false",
        "scanner.modules.waf.enabled=false", "scanner.modules.zone-transfer.enabled=false",
        "scanner.rate-limit.scans-per-hour=2", "scanner.turnstile.site-key=site-key-teste",
        "scanner.turnstile.secret-key=secret-teste"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker"})
@Import({TestcontainersConfiguration.class, ScanFlowIntegrationTest.Fakes.class})
class ScanFlowIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {

        static final AtomicInteger flakyLookups = new AtomicInteger();

        /** Cloudflare stand-in: only the token "ok" is valid. */
        @Bean
        @Primary
        TurnstileVerifier fakeTurnstile() {
            return (token, remoteIp) -> token.equals("ok");
        }

        @Bean
        @Primary
        HostResolver fakeResolver() {
            return host -> switch (host) {
                case "exemplo.com", "modulo-quebrado.exemplo.com" -> List.of(InetAddress.getByName("93.184.215.14"));
                case "interno.exemplo.com" -> List.of(InetAddress.getByName("10.0.0.8"));
                // OK for the api, then the worker's lookups blow up: simulates an infrastructure failure.
                case "instavel.exemplo.com" -> {
                    if (flakyLookups.getAndIncrement() == 0) {
                        yield List.of(InetAddress.getByName("93.184.215.14"));
                    }
                    throw new IllegalStateException("resolver down");
                }
                default -> throw new UnknownHostException(host);
            };
        }

        /** No network: the real headers and cookies modules see a page with strong headers. */
        @Bean
        @Primary
        TargetPageFactory fakePages() {
            return new TargetPageFactory(null, null) {
                @Override
                public TargetPage create(ValidatedTarget target) {
                    var headers = Fixtures.headers(
                            "strict-transport-security", "max-age=31536000",
                            "content-security-policy", "default-src 'self'; frame-ancestors 'none'",
                            "x-content-type-options", "nosniff",
                            "referrer-policy", "strict-origin-when-cross-origin",
                            "permissions-policy", "camera=()",
                            "set-cookie", "sid=x; Secure; HttpOnly; SameSite=Lax");
                    return Fixtures.page(Fixtures.response(target.uri().toString(), 200, headers), null);
                }
            };
        }

        @Bean
        ScannerModule fakeHeaders() {
            return new ScannerModule() {
                @Override
                public String id() {
                    return "fake-headers";
                }

                @Override
                public Set<ScanType> supportedTypes() {
                    return Set.of(ScanType.PASSIVE);
                }

                @Override
                public List<ModuleFinding> scan(ScanContext ctx) {
                    return List.of(
                            ModuleFinding.of("headers.hsts-missing", Severity.MEDIUM, Map.of("url", ctx.target().uri().toString())),
                            ModuleFinding.of("headers.hsts-missing", Severity.MEDIUM, Map.of()),
                            ModuleFinding.of("headers.csp-missing", Severity.HIGH, Map.of()));
                }
            };
        }

        @Bean
        ScannerModule fakeBroken() {
            return new ScannerModule() {
                @Override
                public String id() {
                    return "fake-broken";
                }

                @Override
                public Set<ScanType> supportedTypes() {
                    return Set.of(ScanType.PASSIVE);
                }

                @Override
                public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
                    if (ctx.target().host().startsWith("modulo-quebrado")) {
                        throw new ScannerException("tool crashed");
                    }
                    return List.of();
                }
            };
        }
    }

    @Autowired
    MockMvcTester mvc;

    @Autowired
    ScanRepository scans;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    RabbitTemplate rabbit;

    @Autowired
    ScanProgressHub progressHub;

    private static final AtomicInteger nextIp = new AtomicInteger(1);

    /** Each call comes from a new client address, so the rate limit only matters where tested. */
    private MvcTestResult post(String json) {
        int n = nextIp.getAndIncrement();
        return postFrom("198.51." + (n / 250) + "." + (n % 250 + 1), withToken(json));
    }

    private MvcTestResult postFrom(String remoteAddr, String json) {
        return postFrom(remoteAddr, json, null);
    }

    private MvcTestResult postFrom(String remoteAddr, String json, String language) {
        var builder = mvc.post().uri("/api/scans").contentType(MediaType.APPLICATION_JSON).content(json);
        if (language != null) {
            builder = builder.header("Accept-Language", language);
        }
        return builder
                .with(csrf())
                .with(request -> {
                    request.setRemoteAddr(remoteAddr);
                    return request;
                })
                .exchange();
    }

    private static String withToken(String json) {
        return json.startsWith("{\"") ? "{\"turnstileToken\":\"ok\"," + json.substring(1) : json;
    }

    private UUID createScan(String url) {
        MvcTestResult result = post("{\"url\":\"" + url + "\"}");
        assertThat(result).hasStatus(202);
        assertThat(result).headers().containsHeader("Location");
        assertThat(result).bodyJson().extractingPath("$.status").isEqualTo("PENDING");
        String id = com.jayway.jsonpath.JsonPath.read(contentOf(result), "$.id");
        return UUID.fromString(id);
    }

    private static String contentOf(MvcTestResult result) {
        try {
            return result.getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8);
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    private ScanStatus awaitFinished(UUID id) {
        await().atMost(Duration.ofSeconds(30)).until(() -> scans.findById(id).orElseThrow().getStatus().isFinished());
        return scans.findById(id).orElseThrow().getStatus();
    }

    @Test
    void passiveScanRunsThroughQueueAndWorker() {
        UUID id = createScan("https://Exemplo.com/");

        assertThat(awaitFinished(id)).isEqualTo(ScanStatus.COMPLETED);

        var body = assertThat(mvc.get().uri("/api/scans/{id}", id)).hasStatusOk().bodyJson();
        body.extractingPath("$.status").isEqualTo("COMPLETED");
        body.extractingPath("$.url").isEqualTo("https://exemplo.com/");
        body.extractingPath("$.score").isEqualTo(80); // 100 - HIGH 15 - MEDIUM 5 (hsts counted once)
        body.extractingPath("$.grade").isEqualTo("B");
        body.extractingPath("$.findings.length()").isEqualTo(2);
        body.extractingPath("$.findings[?(@.checkId=='headers.hsts-missing')].title").asArray()
                .containsExactly("HSTS header missing");
        assertThat(mvc.get().uri("/api/scans/{id}", id).header("Accept-Language", "pt-BR,pt;q=0.9")).hasStatusOk()
                .bodyJson().extractingPath("$.findings[?(@.checkId=='headers.hsts-missing')].title").asArray()
                .containsExactly("Cabeçalho HSTS ausente");
        assertThat(mvc.get().uri("/api/scans/{id}?lang=pt-BR", id)).hasStatusOk()
                .bodyJson().extractingPath("$.findings[?(@.checkId=='headers.hsts-missing')].impact").asArray()
                .containsExactly("Um atacante na mesma rede pode forçar a primeira conexão sem criptografia (SSL stripping) e capturar dados.");
        body.extractingPath("$.findings[?(@.checkId=='headers.hsts-missing')].owaspCategory").asArray()
                .containsExactly("A02:2025");
        body.extractingPath("$.expiresAt").isNotNull();
    }

    @Test
    void workerPublishesProgressThatReachesTheEventStream() {
        UUID id = createScan("https://modulo-quebrado.exemplo.com/");
        assertThat(awaitFinished(id)).isEqualTo(ScanStatus.COMPLETED);

        // The api instance got the worker's snapshots through the scan.progress exchange.
        await().atMost(Duration.ofSeconds(10)).until(() -> progressHub.latest(id)
                .map(m -> m.status() == ScanStatus.COMPLETED).orElse(false));
        ScanProgressMessage last = progressHub.latest(id).orElseThrow();
        assertThat(last.modules()).contains(
                new ModuleProgress("fake-headers", ModuleProgress.State.DONE),
                new ModuleProgress("fake-broken", ModuleProgress.State.FAILED));

        MvcTestResult stream = mvc.get().uri("/api/scans/{id}/events", id).exchange();
        assertThat(stream).hasStatusOk();
        assertThat(stream.getResponse().getContentType()).startsWith("text/event-stream");
        assertThat(contentOf(stream)).contains("event:progress", "\"status\":\"COMPLETED\"", "\"fake-broken\"");
    }

    @Test
    void failingModuleDoesNotFailTheScan() {
        UUID id = createScan("https://modulo-quebrado.exemplo.com/");

        assertThat(awaitFinished(id)).isEqualTo(ScanStatus.COMPLETED);
        assertThat(scans.findById(id).orElseThrow().getModuleErrors()).containsOnlyKeys("fake-broken");
    }

    @Test
    void retriesThreeTimesThenFailsAndRoutesToDlq() {
        Fakes.flakyLookups.set(0);
        UUID id = createScan("https://instavel.exemplo.com/");

        assertThat(awaitFinished(id)).isEqualTo(ScanStatus.FAILED);
        Scan scan = scans.findById(id).orElseThrow();
        assertThat(scan.getAttempts()).isEqualTo(ScanWorker.MAX_ATTEMPTS);
        assertThat(scan.getModuleErrors()).containsKey("worker");

        Object dead = rabbit.receiveAndConvert(ScanQueues.SCAN_REQUESTED_DLQ, 10_000);
        assertThat(dead).isEqualTo(new ScanRequestedMessage(id));
    }

    /** Reads the DLQ until a message with this body shows up (other tests also dead-letter messages). */
    private boolean deadLettered(String body) {
        long until = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < until) {
            org.springframework.amqp.core.Message m = rabbit.receive(ScanQueues.SCAN_REQUESTED_DLQ, 1_000);
            if (m != null && new String(m.getBody(), java.nio.charset.StandardCharsets.UTF_8).contains(body)) {
                return true;
            }
        }
        return false;
    }

    @Test
    void unreadableMessageGoesStraightToTheDlq() {
        var props = new org.springframework.amqp.core.MessageProperties();
        props.setContentType("application/json");
        rabbit.send("", ScanQueues.SCAN_REQUESTED,
                new org.springframework.amqp.core.Message("{not json poison-1".getBytes(java.nio.charset.StandardCharsets.UTF_8), props));

        assertThat(deadLettered("poison-1")).isTrue();
    }

    @Test
    void duplicateMessageForARunningScanIsIgnored() throws Exception {
        Instant now = Instant.now();
        Scan scan = Scan.anonymous("https://exemplo.com/", "exemplo.com", ScanType.PASSIVE, now, now.plusSeconds(3600));
        scan.markRunning(now); // another worker has it
        UUID id = scans.save(scan).getId();

        rabbit.convertAndSend("", ScanQueues.SCAN_REQUESTED, new ScanRequestedMessage(id));
        Thread.sleep(2_000);

        Scan after = scans.findById(id).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(ScanStatus.RUNNING);
        assertThat(after.getAttempts()).isEqualTo(1);
        assertThat(rabbit.receive(ScanQueues.SCAN_REQUESTED_DLQ, 500)).isNull();
    }

    @Test
    void messageForAFinishedScanIsIgnored() throws Exception {
        UUID id = createScan("https://exemplo.com/");
        assertThat(awaitFinished(id)).isEqualTo(ScanStatus.COMPLETED);
        Instant finishedAt = scans.findById(id).orElseThrow().getFinishedAt();

        rabbit.convertAndSend("", ScanQueues.SCAN_REQUESTED, new ScanRequestedMessage(id));
        Thread.sleep(2_000);

        Scan after = scans.findById(id).orElseThrow();
        assertThat(after.getAttempts()).isEqualTo(1);
        assertThat(after.getFinishedAt()).isEqualTo(finishedAt);
    }

    @Test
    void rejectsInternalTargetWithProblemDetailInTheRequestLanguage() {
        var body = assertThat(post("{\"url\":\"https://interno.exemplo.com/\"}")).hasStatus(422).bodyJson();
        body.extractingPath("$.reason").isEqualTo("BLOCKED_ADDRESS");
        body.extractingPath("$.detail").asString().contains("internal or reserved address");
        var pt = assertThat(postFrom("198.51.99.1", withToken("{\"url\":\"https://interno.exemplo.com/\"}"), "pt-BR"))
                .hasStatus(422).bodyJson();
        pt.extractingPath("$.reason").isEqualTo("BLOCKED_ADDRESS");
        pt.extractingPath("$.detail").asString().contains("endereço interno");
    }

    @Test
    void rejectsActiveScanWithoutLogin() {
        assertThat(post("{\"url\":\"https://exemplo.com/\",\"type\":\"ACTIVE\"}")).hasStatus(403);
    }

    @Test
    void rejectsBlankUrl() {
        var body = assertThat(post("{\"url\":\" \"}")).hasStatus(400).bodyJson();
        body.extractingPath("$.errors.url").isEqualTo("Enter the URL.");
        assertThat(postFrom("198.51.99.2", withToken("{\"url\":\" \"}"), "pt")).hasStatus(400).bodyJson()
                .extractingPath("$.errors.url").isEqualTo("Informe a URL.");
    }

    @Test
    void rejectsMalformedJsonInTheRequestLanguage() {
        var body = assertThat(post("{not json")).hasStatus(400).bodyJson();
        body.extractingPath("$.title").isEqualTo("Invalid request");
        assertThat(postFrom("198.51.99.3", "{not json", "pt-BR")).hasStatus(400).bodyJson()
                .extractingPath("$.title").isEqualTo("Requisição inválida");
    }

    @Test
    void limitsScansPerClientAddress() {
        String body = withToken("{\"url\":\"https://interno.exemplo.com/\"}");
        assertThat(postFrom("203.0.113.7", body)).hasStatus(422);
        assertThat(postFrom("203.0.113.7", body)).hasStatus(422);

        MvcTestResult limited = postFrom("203.0.113.7", body);
        assertThat(limited).hasStatus(429);
        assertThat(limited).headers().containsHeader("Retry-After");
        assertThat(limited).bodyJson().extractingPath("$.detail").asString().contains("scan limit");
        // Another client is not affected; IPv6 counts per /64.
        assertThat(postFrom("203.0.113.8", body)).hasStatus(422);
        assertThat(postFrom("2001:db8:1:2::1", body)).hasStatus(422);
        assertThat(postFrom("2001:db8:1:2::ffff", body)).hasStatus(422);
        assertThat(postFrom("2001:db8:1:2:abcd::9", body)).hasStatus(429);
    }

    @Test
    void requiresAValidTurnstileToken() {
        var missing = assertThat(postFrom("203.0.113.20", "{\"url\":\"https://exemplo.com/\"}")).hasStatus(400).bodyJson();
        missing.extractingPath("$.reason").isEqualTo("TURNSTILE_FAILED");
        missing.extractingPath("$.detail").asString().contains("robot");
        assertThat(postFrom("203.0.113.21", "{\"url\":\"https://exemplo.com/\",\"turnstileToken\":\"forjado\"}"))
                .hasStatus(400);
    }

    @Test
    void publicConfigHasTheSiteKeyButNotTheSecret() {
        var body = assertThat(mvc.get().uri("/api/config")).hasStatusOk().bodyJson();
        body.extractingPath("$.turnstileSiteKey").isEqualTo("site-key-teste");
        assertThat(mvc.get().uri("/api/config")).bodyText().doesNotContain("secret-teste");
    }

    @Test
    void unknownScanIsNotFound() {
        assertThat(mvc.get().uri("/api/scans/{id}", UUID.randomUUID())).hasStatus(404);
    }

    @Test
    void expiredAnonymousScanIsNotFound() {
        UUID id = insertScan(null, Instant.now().minus(Duration.ofMinutes(1)));
        assertThat(mvc.get().uri("/api/scans/{id}", id)).hasStatus(404);
    }

    @Test
    void scanOwnedByAUserIsNotReachableAnonymously() {
        UUID id = insertScan(UUID.randomUUID(), null);
        assertThat(mvc.get().uri("/api/scans/{id}", id)).hasStatus(404);
    }

    @Autowired
    ExpiredScanCleanup cleanup;

    @Test
    void cleanupDeletesOnlyExpiredAnonymousScansWithTheirFindings() {
        UUID expired = insertScan(null, Instant.now().minus(Duration.ofMinutes(1)));
        jdbc.update("""
                INSERT INTO finding (id, scan_id, module, check_id, severity, fingerprint)
                VALUES (?, ?, 'headers', 'headers.hsts-missing', 'MEDIUM', 'fp')
                """, UUID.randomUUID(), expired);
        UUID running = insertScan(null, Instant.now().minus(Duration.ofMinutes(1)), "RUNNING");
        UUID valid = insertScan(null, Instant.now().plus(Duration.ofDays(1)));
        UUID owned = insertScan(UUID.randomUUID(), null);

        assertThat(cleanup.deleteExpired()).isPositive();

        assertThat(scans.existsById(expired)).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM finding WHERE scan_id = ?", Integer.class, expired))
                .isZero();
        assertThat(scans.existsById(running)).isTrue();
        assertThat(scans.existsById(valid)).isTrue();
        assertThat(scans.existsById(owned)).isTrue();
    }

    private UUID insertScan(UUID ownerId, Instant expiresAt) {
        return insertScan(ownerId, expiresAt, "COMPLETED");
    }

    private UUID insertScan(UUID ownerId, Instant expiresAt, String status) {
        UUID id = UUID.randomUUID();
        if (ownerId != null) {
            jdbc.update("INSERT INTO app_user (id, provider, provider_id) VALUES (?, 'GITHUB', ?)",
                    ownerId, ownerId.toString());
        }
        jdbc.update("""
                INSERT INTO scan (id, owner_id, url, host, type, status, expires_at)
                VALUES (?, ?, 'https://exemplo.com/', 'exemplo.com', 'PASSIVE', ?, ?)
                """, id, ownerId, status, expiresAt == null ? null : java.sql.Timestamp.from(expiresAt));
        return id;
    }
}
