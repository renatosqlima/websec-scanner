package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.oauth2Login;

import com.websecscanner.TestcontainersConfiguration;
import com.websecscanner.auth.AuthProvider;
import com.websecscanner.auth.OAuthClients;
import com.websecscanner.auth.UserAccounts;
import com.websecscanner.security.HostResolver;
import com.websecscanner.target.Target;
import com.websecscanner.target.TargetRepository;
import com.websecscanner.target.VerificationMethod;
import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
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

/** Weekly monitoring: turning it on and off, isolation, and the scheduler starting due scans. */
@SpringBootTest(properties = {"scanner.turnstile.enabled=false", "scanner.monitoring.cron=-",
        "auth.github.client-id=github-client", "auth.github.client-secret=github-secret"})
@AutoConfigureMockMvc
@ActiveProfiles("api") // no worker: scheduled scans stay PENDING
@Import({TestcontainersConfiguration.class, MonitoringIntegrationTest.Fakes.class})
class MonitoringIntegrationTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Fakes {
        @Bean
        @Primary
        HostResolver fakeResolver() {
            return host -> host.startsWith("interno")
                    ? List.of(InetAddress.getByName("10.0.0.8"))
                    : List.of(InetAddress.getByName("93.184.215.14"));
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
    MonitoringScheduler scheduler;

    private UUID aliceId;
    private OAuth2LoginRequestPostProcessor alice;
    private OAuth2LoginRequestPostProcessor bob;

    @BeforeEach
    void users() {
        String a = String.valueOf(nextUser.incrementAndGet());
        String b = String.valueOf(nextUser.incrementAndGet());
        aliceId = accounts.upsert(AuthProvider.GITHUB, a, null, "Alice").getId();
        accounts.upsert(AuthProvider.GITHUB, b, null, "Bob");
        alice = login(a);
        bob = login(b);
        // Leftovers of other tests must not be picked up by the scheduler runs below.
        targets.findAll().forEach(t -> {
            t.disableMonitoring();
            targets.save(t);
        });
    }

    private OAuth2LoginRequestPostProcessor login(String githubId) {
        return oauth2Login().clientRegistration(clients.findByRegistrationId("github")).oauth2User(new DefaultOAuth2User(
                AuthorityUtils.createAuthorityList("OAUTH2_USER"), Map.of("id", githubId), "id"));
    }

    private Target target(String prefix, boolean verified) {
        Target t = new Target(aliceId, prefix + "-" + UUID.randomUUID() + ".exemplo.com", Instant.now());
        if (verified) {
            t.markVerified(VerificationMethod.DNS_TXT, Instant.now());
        }
        return targets.save(t);
    }

    private org.springframework.test.web.servlet.assertj.MvcTestResult monitoring(
            OAuth2LoginRequestPostProcessor user, UUID id, String type) {
        return mvc.put().uri("/api/targets/{id}/monitoring", id).with(user).with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content(type == null ? "{\"type\":null}" : "{\"type\":\"" + type + "\"}").exchange();
    }

    @Test
    void ownerTurnsMonitoringOnAndTheSchedulerStartsAWeeklyScan() {
        Target site = target("monitorado", true);

        var body = assertThat(monitoring(alice, site.getId(), "PASSIVE")).hasStatusOk().bodyJson();
        body.extractingPath("$.monitorType").isEqualTo("PASSIVE");
        body.extractingPath("$.nextScanAt").isNotNull();

        assertThat(scheduler.runDue()).isEqualTo(1);

        List<Scan> history = scans.findTop100ByOwnerIdOrderByCreatedAtDesc(aliceId);
        assertThat(history).singleElement().satisfies(scan -> {
            assertThat(scan.getHost()).isEqualTo(site.getHost());
            assertThat(scan.getUrl()).isEqualTo("https://" + site.getHost() + "/");
            assertThat(scan.getType()).isEqualTo(ScanType.PASSIVE);
            assertThat(scan.isScheduled()).isTrue();
            assertThat(scan.getStatus()).isEqualTo(ScanStatus.PENDING);
        });
        Instant next = targets.findById(site.getId()).orElseThrow().getNextScanAt();
        assertThat(next).isCloseTo(Instant.now().plus(Duration.ofDays(7)), Assertions.within(1, ChronoUnit.MINUTES));

        // Not due again for a week, and a queued scan of the site is never doubled.
        assertThat(scheduler.runDue()).isZero();
        assertThat(mvc.get().uri("/api/scans").with(alice)).bodyJson().extractingPath("$[0].scheduled").isEqualTo(true);
    }

    @Test
    void unverifiedSiteCannotBeMonitoredAndOtherUsersSeeNothing() {
        Target unverified = target("nao-verificado", false);
        Target site = target("de-alice", true);

        assertThat(monitoring(alice, unverified.getId(), "PASSIVE")).hasStatus(409);
        assertThat(monitoring(bob, site.getId(), "ACTIVE")).hasStatus(404);
        assertThat(targets.findById(site.getId()).orElseThrow().getMonitorType()).isNull();
        assertThat(mvc.put().uri("/api/targets/{id}/monitoring", site.getId()).with(csrf())
                .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"PASSIVE\"}")).hasStatus(401);
    }

    @Test
    void turningMonitoringOffStopsTheScans() {
        Target site = target("desligado", true);
        monitoring(alice, site.getId(), "ACTIVE");

        assertThat(monitoring(alice, site.getId(), null)).hasStatusOk().bodyJson()
                .extractingPath("$.monitorType").isNull();
        assertThat(scheduler.runDue()).isZero();
    }

    @Test
    void schedulerSkipsBusySitesLostProofsAndPrivateAddresses() {
        Target busy = target("ocupado", true);
        busy.enableMonitoring(ScanType.PASSIVE, Instant.now());
        targets.save(busy);
        scans.save(Scan.owned(aliceId, "https://" + busy.getHost() + "/", busy.getHost(), ScanType.PASSIVE, Instant.now()));

        Target lost = target("sem-prova", true);
        lost.enableMonitoring(ScanType.ACTIVE, Instant.now());
        lost.markUnverified(); // the worker found the proof gone
        lost.enableMonitoring(ScanType.ACTIVE, Instant.now()); // stale row as if it raced with that
        targets.save(lost);

        Target internal = target("interno", true);
        internal.enableMonitoring(ScanType.PASSIVE, Instant.now());
        targets.save(internal);

        assertThat(scheduler.runDue()).isZero();

        assertThat(targets.findById(busy.getId()).orElseThrow().getNextScanAt())
                .isCloseTo(Instant.now().plus(MonitoringScheduler.BUSY_RETRY), Assertions.within(1, ChronoUnit.MINUTES));
        assertThat(targets.findById(lost.getId()).orElseThrow().getMonitorType()).isNull();
        assertThat(targets.findById(internal.getId()).orElseThrow().getNextScanAt())
                .isAfter(Instant.now().plus(Duration.ofHours(23)));
    }

    private static final class Assertions {
        static org.assertj.core.data.TemporalUnitOffset within(long amount, ChronoUnit unit) {
            return new org.assertj.core.data.TemporalUnitWithinOffset(amount, unit);
        }
    }
}
