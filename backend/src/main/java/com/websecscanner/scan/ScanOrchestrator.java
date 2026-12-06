package com.websecscanner.scan;

import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Runs every module that supports the scan type. A failing module is recorded in moduleErrors and
 * the others keep running. Findings are deduplicated by fingerprint.
 */
@Component
@Profile("worker")
public class ScanOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(ScanOrchestrator.class);
    static final String MODULE_ERROR_MESSAGE = "O módulo não conseguiu concluir a verificação.";
    static final String TIMEOUT_MESSAGE = "A verificação foi interrompida pelo tempo limite do scan.";
    /** Global limit for one scan (all modules together). */
    public static final Duration DEFAULT_SCAN_TIMEOUT = Duration.ofMinutes(30);
    static final Duration STOP_GRACE = Duration.ofSeconds(30);

    public record DetectedFinding(String module, ModuleFinding finding, String fingerprint) {
    }

    /** @param modulesRun how many modules supported the scan type and were started */
    public record Outcome(List<DetectedFinding> findings, Map<String, String> moduleErrors, int modulesRun) {

        /** Every module failed (usually the site could not be reached): there is no result to grade. */
        public boolean allModulesFailed() {
            return modulesRun > 0 && moduleErrors.size() == modulesRun;
        }
    }

    private final List<ScannerModule> modules;
    private final Duration scanTimeout;

    @Autowired
    public ScanOrchestrator(List<ScannerModule> modules,
            @Value("${scanner.scan-timeout:30m}") Duration scanTimeout) {
        this.modules = List.copyOf(modules);
        this.scanTimeout = scanTimeout;
    }

    public ScanOrchestrator(List<ScannerModule> modules) {
        this(modules, DEFAULT_SCAN_TIMEOUT);
    }

    /**
     * Runs the modules one after the other within the global timeout. A module still running when
     * time is up is interrupted (external tools are killed by the ProcessRunner); it and the modules
     * that did not start are reported as timed out, and the findings of the others are kept.
     */
    public Outcome run(ScanContext ctx) {
        Instant deadline = Instant.now().plus(scanTimeout);
        Map<String, DetectedFinding> byFingerprint = new LinkedHashMap<>();
        Map<String, String> moduleErrors = new LinkedHashMap<>();
        int modulesRun = 0;
        for (ScannerModule module : modules) {
            if (!module.supportedTypes().contains(ctx.type())) {
                continue;
            }
            modulesRun++;
            Duration remaining = Duration.between(Instant.now(), deadline);
            if (remaining.isNegative() || remaining.isZero()) {
                moduleErrors.put(module.id(), TIMEOUT_MESSAGE);
                continue;
            }
            try {
                List<ModuleFinding> found = runWithin(module, ctx, remaining);
                for (ModuleFinding f : found == null ? List.<ModuleFinding>of() : found) {
                    String fingerprint = fingerprint(module.id(), f);
                    byFingerprint.putIfAbsent(fingerprint, new DetectedFinding(module.id(), f, fingerprint));
                }
            } catch (TimeoutException e) {
                log.warn("Module {} timed out for scan {}", module.id(), ctx.scanId());
                moduleErrors.put(module.id(), TIMEOUT_MESSAGE);
            } catch (InterruptedException e) {
                // The worker itself is stopping: give up on the scan (the message is redelivered).
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while scanning", e);
            } catch (ScannerException | RuntimeException e) {
                // Exception class only: messages may echo target content.
                log.warn("Module {} failed for scan {}: {}", module.id(), ctx.scanId(), e.getClass().getSimpleName());
                moduleErrors.put(module.id(), MODULE_ERROR_MESSAGE);
            }
        }
        return new Outcome(List.copyOf(byFingerprint.values()), moduleErrors, modulesRun);
    }

    private static List<ModuleFinding> runWithin(ScannerModule module, ScanContext ctx, Duration timeout)
            throws ScannerException, TimeoutException, InterruptedException {
        ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
        Future<List<ModuleFinding>> future = executor.submit(() -> module.scan(ctx));
        try {
            return future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof ScannerException se) {
                throw se;
            }
            if (e.getCause() instanceof RuntimeException re) {
                throw re;
            }
            throw new ScannerException("Module failed", e.getCause());
        } finally {
            // On timeout this interrupts the module: external tools are killed and ZAP scans stopped.
            // A module that ignores the interrupt is left behind after a grace period.
            executor.shutdownNow();
            executor.awaitTermination(STOP_GRACE.toMillis(), TimeUnit.MILLISECONDS);
        }
    }

    static String fingerprint(String module, ModuleFinding finding) {
        String key = module + "\n" + finding.checkId() + "\n" + finding.fingerprintKey();
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
