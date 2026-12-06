package com.websecscanner.scan;

import com.websecscanner.finding.Finding;
import com.websecscanner.finding.FindingCatalog;
import com.websecscanner.finding.FindingRepository;
import com.websecscanner.finding.Grade;
import com.websecscanner.finding.GradeCalculator;
import com.websecscanner.finding.GradeCalculator.ScoredCheck;
import com.websecscanner.scanner.TargetPageFactory;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.access.AuthContext;
import com.websecscanner.scanner.access.CredentialsSealer;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/** Processes one scan: PENDING -> RUNNING -> COMPLETED/FAILED. */
@Service
@Profile("worker")
public class ScanWorker {

    public static final int MAX_ATTEMPTS = 3;

    public enum Result {
        /** Scan finished (COMPLETED or FAILED by a rejected target): ack. */
        DONE,
        /** Nothing to do (missing, finished, or already running elsewhere): ack. */
        SKIPPED,
        /** Attempts exhausted (e.g. the worker kept dying): scan FAILED, message goes to the DLQ. */
        GAVE_UP
    }

    static final String UNREACHABLE_MESSAGE = "Não foi possível acessar o site para analisá-lo.";
    static final String GAVE_UP_MESSAGE = "Não foi possível concluir o scan depois de várias tentativas.";

    private final ScanRepository scans;
    private final FindingRepository findings;
    private final ScanOrchestrator orchestrator;
    private final GradeCalculator gradeCalculator;
    private final TargetGuard targetGuard;
    private final TargetPageFactory pageFactory;
    private final ActiveScanAuthorizer activeAuthorizer;
    private final FindingCatalog catalog;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final ScanProgressPublisher progress;
    private final CredentialsSealer sealer;

    public ScanWorker(ScanRepository scans, FindingRepository findings, ScanOrchestrator orchestrator,
            GradeCalculator gradeCalculator, TargetGuard targetGuard, TargetPageFactory pageFactory,
            ActiveScanAuthorizer activeAuthorizer, FindingCatalog catalog, TransactionTemplate tx, Clock clock,
            ScanProgressPublisher progress, CredentialsSealer sealer) {
        this.sealer = sealer;
        this.progress = progress;
        this.activeAuthorizer = activeAuthorizer;
        this.scans = scans;
        this.findings = findings;
        this.orchestrator = orchestrator;
        this.gradeCalculator = gradeCalculator;
        this.targetGuard = targetGuard;
        this.pageFactory = pageFactory;
        this.catalog = catalog;
        this.tx = tx;
        this.clock = clock;
    }

    /**
     * @param redelivered the broker's redelivered flag: a RUNNING scan is retried only on redelivery
     *     (previous attempt failed or the worker died); otherwise the message is a duplicate.
     */
    public Result process(UUID scanId, boolean redelivered) {
        return process(scanId, redelivered, null);
    }

    /**
     * @param sealedCredentials test accounts of an authenticated scan, sealed by the api; opened only
     *     here, kept in memory for this run and never stored or logged
     */
    public Result process(UUID scanId, boolean redelivered, String sealedCredentials) {
        record Start(Scan scan, Result early) {
        }
        Start start = tx.execute(status -> {
            Scan s = scans.findById(scanId).orElse(null);
            if (s == null || s.getStatus().isFinished()) {
                return new Start(null, Result.SKIPPED);
            }
            if (s.getStatus() == ScanStatus.RUNNING && !redelivered) {
                return new Start(null, Result.SKIPPED);
            }
            if (s.getAttempts() >= MAX_ATTEMPTS) {
                s.markFailed("worker", GAVE_UP_MESSAGE, clock.instant());
                return new Start(null, Result.GAVE_UP);
            }
            s.markRunning(clock.instant());
            return new Start(s, null);
        });
        if (start.early() != null) {
            if (start.early() == Result.GAVE_UP) {
                progress.publish(scanId, ScanStatus.FAILED, List.of());
            }
            return start.early();
        }
        Scan scan = start.scan();
        AuthContext auth = authContext(scan, sealedCredentials);
        // Published after the RUNNING commit, so a page that reloads on this event sees the new status.
        // Modules decide from the type and the auth only, so the target and page are not needed yet.
        List<ModuleProgress> planned = orchestrator.plan(new ScanContext(scanId, scan.getType(), null, null, auth)).stream()
                .map(id -> new ModuleProgress(id, ModuleProgress.State.PENDING)).toList();
        progress.publish(scanId, ScanStatus.RUNNING, planned);

        ValidatedTarget target;
        try {
            target = targetGuard.validate(scan.getUrl()); // DNS may have changed since the api checked it
        } catch (TargetRejectedException e) {
            tx.executeWithoutResult(status -> scans.findById(scanId)
                    .ifPresent(s -> s.markFailed("target", e.getMessage(), clock.instant())));
            progress.publish(scanId, ScanStatus.FAILED, List.of());
            return Result.DONE;
        }

        Optional<String> refusal = activeAuthorizer.refusal(scan);
        if (refusal.isPresent()) {
            tx.executeWithoutResult(status -> scans.findById(scanId)
                    .ifPresent(s -> s.markFailed("domain", refusal.get(), clock.instant())));
            progress.publish(scanId, ScanStatus.FAILED, List.of());
            return Result.DONE;
        }

        AtomicReference<List<ModuleProgress>> last = new AtomicReference<>(planned);
        ScanOrchestrator.Outcome outcome = orchestrator.run(
                new ScanContext(scanId, scan.getType(), target, pageFactory.create(target), auth),
                modules -> {
                    last.set(modules);
                    progress.publish(scanId, ScanStatus.RUNNING, modules);
                });
        if (outcome.allModulesFailed()) {
            tx.executeWithoutResult(status -> scans.findById(scanId)
                    .ifPresent(s -> s.markFailed("target", UNREACHABLE_MESSAGE, clock.instant())));
            progress.publish(scanId, ScanStatus.FAILED, last.get());
            return Result.DONE;
        }
        Grade grade = gradeCalculator.calculate(outcome.findings().stream()
                .map(d -> new ScoredCheck(d.finding().checkId(), d.finding().severity()))
                .toList());

        tx.executeWithoutResult(status -> {
            Scan s = scans.findById(scanId).orElseThrow();
            findings.deleteAll(findings.findByScanId(scanId)); // a retried attempt starts clean
            findings.flush();
            findings.saveAll(outcome.findings().stream()
                    .map(d -> new Finding(scanId, d.module(), d.finding().checkId(), d.finding().severity(),
                            catalog.owaspCategory(d.finding().checkId()), d.finding().evidence(), d.fingerprint()))
                    .toList());
            s.markCompleted(grade.score(), grade.letter(), outcome.moduleErrors(), clock.instant());
        });
        progress.publish(scanId, ScanStatus.COMPLETED, last.get());
        return Result.DONE;
    }

    /**
     * The credentials of an authenticated scan, or why they cannot be used (shown as the module's
     * error). Null for a scan that did not ask for it. Only ACTIVE scans get them, like in the api.
     */
    private AuthContext authContext(Scan scan, String sealed) {
        if (!scan.isAuthenticated() || scan.getType() != ScanType.ACTIVE) {
            return null;
        }
        if (sealed == null) {
            return AuthContext.failed("As credenciais do scan autenticado não chegaram ao worker.");
        }
        try {
            return AuthContext.of(sealer.open(scan.getId(), sealed));
        } catch (CredentialsSealer.SealException e) {
            return AuthContext.failed(e.getMessage());
        }
    }

    /**
     * Records a failed attempt. Returns true when attempts are exhausted: the scan is now FAILED and
     * the message must go to the DLQ.
     */
    public boolean registerFailure(UUID scanId) {
        AtomicReference<Boolean> markedFailed = new AtomicReference<>(false);
        Boolean exhausted = tx.execute(status -> {
            Scan s = scans.findById(scanId).orElse(null);
            if (s == null || s.getStatus().isFinished()) {
                return true;
            }
            if (s.getAttempts() >= MAX_ATTEMPTS) {
                s.markFailed("worker", GAVE_UP_MESSAGE, clock.instant());
                markedFailed.set(true);
                return true;
            }
            return false;
        });
        if (markedFailed.get()) {
            progress.publish(scanId, ScanStatus.FAILED, List.of());
        }
        return Boolean.TRUE.equals(exhausted);
    }
}
