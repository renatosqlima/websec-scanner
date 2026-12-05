package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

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
@SpringBootTest(properties = {"scanner.modules.tls.enabled=false", "scanner.modules.email.enabled=false"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker"})
@Import({TestcontainersConfiguration.class, ScanFlowIntegrationTest.Fakes.class})
class ScanFlowIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {

        static final AtomicInteger flakyLookups = new AtomicInteger();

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

    private MvcTestResult post(String json) {
        return mvc.post().uri("/api/scans").contentType(MediaType.APPLICATION_JSON).content(json).exchange();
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
                .containsExactly("Cabeçalho HSTS ausente");
        body.extractingPath("$.findings[?(@.checkId=='headers.hsts-missing')].owaspCategory").asArray()
                .containsExactly("A02:2025");
        body.extractingPath("$.expiresAt").isNotNull();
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

    @Test
    void rejectsInternalTargetWithProblemDetailInPortuguese() {
        var body = assertThat(post("{\"url\":\"https://interno.exemplo.com/\"}")).hasStatus(422).bodyJson();
        body.extractingPath("$.reason").isEqualTo("BLOCKED_ADDRESS");
        body.extractingPath("$.detail").asString().contains("endereço interno");
    }

    @Test
    void rejectsActiveScanWithoutLogin() {
        assertThat(post("{\"url\":\"https://exemplo.com/\",\"type\":\"ACTIVE\"}")).hasStatus(403);
    }

    @Test
    void rejectsBlankUrl() {
        var body = assertThat(post("{\"url\":\" \"}")).hasStatus(400).bodyJson();
        body.extractingPath("$.errors.url").isEqualTo("Informe a URL.");
    }

    @Test
    void rejectsMalformedJsonInPortuguese() {
        var body = assertThat(post("{not json")).hasStatus(400).bodyJson();
        body.extractingPath("$.title").isEqualTo("Requisição inválida");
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

    private UUID insertScan(UUID ownerId, Instant expiresAt) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO scan (id, owner_id, url, host, type, status, expires_at)
                VALUES (?, ?, 'https://exemplo.com/', 'exemplo.com', 'PASSIVE', 'COMPLETED', ?)
                """, id, ownerId, expiresAt == null ? null : java.sql.Timestamp.from(expiresAt));
        return id;
    }
}
