package com.websecscanner.scan;

import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

    public ScanOrchestrator(List<ScannerModule> modules) {
        this.modules = List.copyOf(modules);
    }

    public Outcome run(ScanContext ctx) {
        Map<String, DetectedFinding> byFingerprint = new LinkedHashMap<>();
        Map<String, String> moduleErrors = new LinkedHashMap<>();
        int modulesRun = 0;
        for (ScannerModule module : modules) {
            if (!module.supportedTypes().contains(ctx.type())) {
                continue;
            }
            modulesRun++;
            try {
                List<ModuleFinding> found = module.scan(ctx);
                for (ModuleFinding f : found == null ? List.<ModuleFinding>of() : found) {
                    String fingerprint = fingerprint(module.id(), f);
                    byFingerprint.putIfAbsent(fingerprint, new DetectedFinding(module.id(), f, fingerprint));
                }
            } catch (ScannerException | RuntimeException e) {
                // Exception class only: messages may echo target content.
                log.warn("Module {} failed for scan {}: {}", module.id(), ctx.scanId(), e.getClass().getSimpleName());
                moduleErrors.put(module.id(), MODULE_ERROR_MESSAGE);
            }
        }
        return new Outcome(List.copyOf(byFingerprint.values()), moduleErrors, modulesRun);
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
