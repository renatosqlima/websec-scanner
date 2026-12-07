package com.websecscanner.scan;

import com.websecscanner.i18n.I18n;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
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
    static final String MODULE_ERROR_MESSAGE = I18n.code("module.error.generic");
    static final String TIMEOUT_MESSAGE = I18n.code("module.error.timeout");
    /** Global limit for one scan (all modules together). */
    public static final Duration DEFAULT_SCAN_TIMEOUT = Duration.ofMinutes(30);
    static final Duration STOP_GRACE = Duration.ofSeconds(30);

    public record DetectedFinding(String module, ModuleFinding finding, String fingerprint) {
    }

    /**
     * @param modulesRun how many modules supported the scan type and were started
     * @param targetModules the modules run that send requests to the site ({@link ScannerModule#contactsTarget})
     */
    public record Outcome(List<DetectedFinding> findings, Map<String, String> moduleErrors, int modulesRun,
            List<String> targetModules) {

        public Outcome(List<DetectedFinding> findings, Map<String, String> moduleErrors, int modulesRun) {
            this(findings, moduleErrors, modulesRun, List.of());
        }

        /** Every module failed: there is no result to grade. */
        public boolean allModulesFailed() {
            return modulesRun > 0 && moduleErrors.size() == modulesRun;
        }

        /**
         * The site could not be scanned: every module that talks to it failed (DNS-only modules may still
         * have answered), or every module failed. A grade from DNS records alone would look like a pass.
         */
        public boolean targetUnreachable() {
            if (targetModules.isEmpty()) {
                return allModulesFailed();
            }
            return moduleErrors.keySet().containsAll(targetModules);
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
        return run(ctx, progress -> {
        });
    }

    /** Called with a snapshot of every module's state whenever a module starts or finishes. */
    @FunctionalInterface
    public interface ProgressListener {
        void onProgress(List<ModuleProgress> modules);
    }

    /** The modules a scan of this type runs, in order. */
    public List<String> plan(ScanType type) {
        return modules.stream().filter(m -> m.supportedTypes().contains(type)).map(ScannerModule::id).toList();
    }

    /** The modules this scan runs, in order (type and {@link ScannerModule#appliesTo}). */
    public List<String> plan(ScanContext ctx) {
        return modules.stream().filter(m -> runs(m, ctx)).map(ScannerModule::id).toList();
    }

    private static boolean runs(ScannerModule module, ScanContext ctx) {
        return module.supportedTypes().contains(ctx.type()) && module.appliesTo(ctx);
    }

    public Outcome run(ScanContext ctx, ProgressListener listener) {
        Instant deadline = Instant.now().plus(scanTimeout);
        Map<String, DetectedFinding> byFingerprint = new LinkedHashMap<>();
        Map<String, String> moduleErrors = new LinkedHashMap<>();
        Map<String, ModuleProgress.State> states = new LinkedHashMap<>();
        plan(ctx).forEach(id -> states.put(id, ModuleProgress.State.PENDING));
        int modulesRun = 0;
        List<String> targetModules = new ArrayList<>();
        for (ScannerModule module : modules) {
            if (!runs(module, ctx)) {
                continue;
            }
            modulesRun++;
            if (module.contactsTarget()) {
                targetModules.add(module.id());
            }
            Duration remaining = Duration.between(Instant.now(), deadline);
            if (remaining.isNegative() || remaining.isZero()) {
                moduleErrors.put(module.id(), TIMEOUT_MESSAGE);
                report(listener, states, module.id(), ModuleProgress.State.FAILED);
                continue;
            }
            report(listener, states, module.id(), ModuleProgress.State.RUNNING);
            try {
                List<ModuleFinding> found = runWithin(module, ctx, remaining);
                for (ModuleFinding f : found == null ? List.<ModuleFinding>of() : found) {
                    String fingerprint = fingerprint(module.id(), f);
                    byFingerprint.putIfAbsent(fingerprint, new DetectedFinding(module.id(), f, fingerprint));
                }
                report(listener, states, module.id(), ModuleProgress.State.DONE);
            } catch (TimeoutException e) {
                log.warn("Module {} timed out for scan {}", module.id(), ctx.scanId());
                moduleErrors.put(module.id(), TIMEOUT_MESSAGE);
                report(listener, states, module.id(), ModuleProgress.State.FAILED);
            } catch (InterruptedException e) {
                // The worker itself is stopping: give up on the scan (the message is redelivered).
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while scanning", e);
            } catch (ScannerException | RuntimeException e) {
                // Exception class only: messages may echo target content.
                log.warn("Module {} failed for scan {}: {}", module.id(), ctx.scanId(), e.getClass().getSimpleName());
                String userMessage = e instanceof ScannerException se ? se.userMessage() : null;
                moduleErrors.put(module.id(), userMessage != null ? userMessage : MODULE_ERROR_MESSAGE);
                report(listener, states, module.id(), ModuleProgress.State.FAILED);
            }
        }
        return new Outcome(List.copyOf(byFingerprint.values()), moduleErrors, modulesRun, List.copyOf(targetModules));
    }

    /** Progress is best effort: a failing listener never affects the scan. */
    private void report(ProgressListener listener, Map<String, ModuleProgress.State> states, String moduleId,
            ModuleProgress.State state) {
        states.put(moduleId, state);
        List<ModuleProgress> snapshot = states.entrySet().stream()
                .map(e -> new ModuleProgress(e.getKey(), e.getValue()))
                .toList();
        try {
            listener.onProgress(snapshot);
        } catch (RuntimeException e) {
            log.warn("Progress listener failed: {}", e.getClass().getSimpleName());
        }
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
