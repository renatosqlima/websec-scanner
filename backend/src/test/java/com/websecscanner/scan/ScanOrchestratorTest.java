package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.ValidatedTarget;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ScanOrchestratorTest {

    private static final ScanContext PASSIVE = new ScanContext(UUID.randomUUID(), ScanType.PASSIVE,
            new ValidatedTarget(URI.create("https://exemplo.com/"), "exemplo.com", 443, List.of()), null);

    private static ScannerModule module(String id, Set<ScanType> types, List<ModuleFinding> result) {
        return new ScannerModule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public Set<ScanType> supportedTypes() {
                return types;
            }

            @Override
            public List<ModuleFinding> scan(ScanContext ctx) {
                return result;
            }
        };
    }

    private static ScannerModule failing(String id, RuntimeException runtime) {
        return new ScannerModule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public Set<ScanType> supportedTypes() {
                return Set.of(ScanType.PASSIVE);
            }

            @Override
            public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
                if (runtime != null) {
                    throw runtime;
                }
                throw new ScannerException("token=secret leaked in message");
            }
        };
    }

    @Test
    void runsOnlyModulesSupportingTheScanType() {
        var orchestrator = new ScanOrchestrator(List.of(
                module("passive", Set.of(ScanType.PASSIVE), List.of(ModuleFinding.of("p.check", Severity.LOW, Map.of()))),
                module("active", Set.of(ScanType.ACTIVE), List.of(ModuleFinding.of("a.check", Severity.HIGH, Map.of())))));

        var outcome = orchestrator.run(PASSIVE);

        assertThat(outcome.findings()).extracting(d -> d.finding().checkId()).containsExactly("p.check");
    }

    @Test
    void failingModuleIsRecordedAndOthersStillRun() {
        var orchestrator = new ScanOrchestrator(List.of(
                failing("broken", null),
                failing("crashing", new IllegalStateException("boom")),
                module("ok", Set.of(ScanType.PASSIVE), List.of(ModuleFinding.of("ok.check", Severity.INFO, Map.of())))));

        var outcome = orchestrator.run(PASSIVE);

        assertThat(outcome.findings()).hasSize(1);
        assertThat(outcome.moduleErrors()).containsOnlyKeys("broken", "crashing");
        assertThat(outcome.moduleErrors().values()).allMatch(msg -> !msg.contains("secret"));
        assertThat(outcome.modulesRun()).isEqualTo(3);
        assertThat(outcome.allModulesFailed()).isFalse();
    }

    @Test
    void reportsWhenEveryModuleFailed() {
        var outcome = new ScanOrchestrator(List.of(failing("a", null), failing("b", null))).run(PASSIVE);
        assertThat(outcome.allModulesFailed()).isTrue();
        assertThat(new ScanOrchestrator(List.of()).run(PASSIVE).allModulesFailed()).isFalse();
    }

    @Test
    void siteIsUnreachableWhenEveryModuleThatTalksToItFailed() {
        ScannerModule dnsOnly = new ScannerModule() {
            @Override
            public String id() {
                return "dns";
            }

            @Override
            public Set<ScanType> supportedTypes() {
                return Set.of(ScanType.PASSIVE);
            }

            @Override
            public boolean contactsTarget() {
                return false;
            }

            @Override
            public List<ModuleFinding> scan(ScanContext ctx) {
                return List.of(ModuleFinding.of("dns.caa-missing", Severity.LOW, Map.of()));
            }
        };

        var down = new ScanOrchestrator(List.of(failing("headers", null), failing("tls", null), dnsOnly)).run(PASSIVE);
        assertThat(down.allModulesFailed()).isFalse();
        assertThat(down.targetUnreachable()).isTrue();

        var up = new ScanOrchestrator(List.of(failing("tls", null),
                module("headers", Set.of(ScanType.PASSIVE), List.of()), dnsOnly)).run(PASSIVE);
        assertThat(up.targetUnreachable()).isFalse();

        assertThat(new ScanOrchestrator(List.of(dnsOnly)).run(PASSIVE).targetUnreachable()).isFalse();
    }

    @Test
    void deduplicatesByFingerprint() {
        var orchestrator = new ScanOrchestrator(List.of(module("cookies", Set.of(ScanType.PASSIVE), List.of(
                new ModuleFinding("cookies.secure-missing", Severity.MEDIUM, Map.of("cookie", "sid"), "sid"),
                new ModuleFinding("cookies.secure-missing", Severity.MEDIUM, Map.of("cookie", "sid", "path", "/a"), "sid"),
                new ModuleFinding("cookies.secure-missing", Severity.MEDIUM, Map.of("cookie", "lang"), "lang")))));

        var outcome = orchestrator.run(PASSIVE);

        assertThat(outcome.findings()).hasSize(2);
        assertThat(outcome.findings()).extracting(ScanOrchestrator.DetectedFinding::fingerprint).doesNotHaveDuplicates();
    }

    @Test
    void fingerprintIsStableAndIgnoresEvidence() {
        var a = new ModuleFinding("headers.hsts-missing", Severity.MEDIUM, Map.of("x", 1), "");
        var b = new ModuleFinding("headers.hsts-missing", Severity.MEDIUM, Map.of("x", 2), "");
        assertThat(ScanOrchestrator.fingerprint("headers", a)).isEqualTo(ScanOrchestrator.fingerprint("headers", b));
        assertThat(ScanOrchestrator.fingerprint("headers", a)).isNotEqualTo(ScanOrchestrator.fingerprint("cookies", a));
    }

    private static ScannerModule slow(String id, java.util.concurrent.atomic.AtomicBoolean interrupted) {
        return new ScannerModule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public Set<ScanType> supportedTypes() {
                return Set.of(ScanType.PASSIVE);
            }

            @Override
            public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
                try {
                    Thread.sleep(10_000);
                    return List.of();
                } catch (InterruptedException e) {
                    interrupted.set(true);
                    throw new ScannerException("Interrupted", e);
                }
            }
        };
    }

    @Test
    void globalTimeoutInterruptsTheRunningModuleAndSkipsTheRest() {
        var interrupted = new java.util.concurrent.atomic.AtomicBoolean();
        var orchestrator = new ScanOrchestrator(List.of(
                module("fast", Set.of(ScanType.PASSIVE), List.of(ModuleFinding.of("headers.hsts-missing", Severity.MEDIUM, Map.of()))),
                slow("slow", interrupted),
                module("later", Set.of(ScanType.PASSIVE), List.of(ModuleFinding.of("headers.csp-missing", Severity.HIGH, Map.of())))),
                java.time.Duration.ofMillis(300));

        long start = System.nanoTime();
        ScanOrchestrator.Outcome outcome = orchestrator.run(PASSIVE);

        assertThat(java.time.Duration.ofNanos(System.nanoTime() - start)).isLessThan(java.time.Duration.ofSeconds(5));
        assertThat(interrupted).isTrue();
        assertThat(outcome.findings()).extracting(d -> d.finding().checkId()).containsExactly("headers.hsts-missing");
        assertThat(outcome.moduleErrors()).containsOnlyKeys("slow", "later")
                .containsValue(ScanOrchestrator.TIMEOUT_MESSAGE);
        assertThat(outcome.allModulesFailed()).isFalse();
    }

    @Test
    void reportsEachModuleStartingAndFinishing() {
        var orchestrator = new ScanOrchestrator(List.of(
                module("headers", Set.of(ScanType.PASSIVE), List.of()),
                failing("broken", null),
                module("active-only", Set.of(ScanType.ACTIVE), List.of())));
        List<List<ModuleProgress>> snapshots = new java.util.ArrayList<>();

        orchestrator.run(PASSIVE, snapshots::add);

        assertThat(orchestrator.plan(ScanType.PASSIVE)).containsExactly("headers", "broken");
        assertThat(snapshots).extracting(s -> s.stream().map(m -> m.id() + ":" + m.state()).toList()).containsExactly(
                List.of("headers:RUNNING", "broken:PENDING"),
                List.of("headers:DONE", "broken:PENDING"),
                List.of("headers:DONE", "broken:RUNNING"),
                List.of("headers:DONE", "broken:FAILED"));
    }

    @Test
    void failingProgressListenerDoesNotStopTheScan() {
        var orchestrator = new ScanOrchestrator(List.of(
                module("headers", Set.of(ScanType.PASSIVE), List.of(ModuleFinding.of("h.check", Severity.LOW, Map.of())))));

        var outcome = orchestrator.run(PASSIVE, s -> {
            throw new IllegalStateException("broker down");
        });

        assertThat(outcome.findings()).hasSize(1);
        assertThat(outcome.moduleErrors()).isEmpty();
    }

    @Test
    void modulesThatDoNotApplyAreLeftOutOfThePlanAndTheRun() {
        ScannerModule needsAuth = new ScannerModule() {
            @Override
            public String id() {
                return "auth-only";
            }

            @Override
            public Set<ScanType> supportedTypes() {
                return Set.of(ScanType.PASSIVE);
            }

            @Override
            public boolean appliesTo(ScanContext ctx) {
                return ctx.auth() != null;
            }

            @Override
            public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
                throw ScannerException.forUser("Não foi possível entrar com a conta A (HTTP 401).");
            }
        };
        var orchestrator = new ScanOrchestrator(List.of(needsAuth,
                module("ok", Set.of(ScanType.PASSIVE), List.of())));

        assertThat(orchestrator.plan(PASSIVE)).containsExactly("ok");
        assertThat(orchestrator.run(PASSIVE).moduleErrors()).isEmpty();

        var withAuth = new ScanContext(PASSIVE.scanId(), ScanType.PASSIVE, PASSIVE.target(), null,
                com.websecscanner.scanner.access.AuthContext.failed("x"));
        assertThat(orchestrator.plan(withAuth)).containsExactly("auth-only", "ok");
        // An error written for the user is shown as is; others stay generic.
        assertThat(orchestrator.run(withAuth).moduleErrors())
                .containsEntry("auth-only", "Não foi possível entrar com a conta A (HTTP 401).");
    }
}
