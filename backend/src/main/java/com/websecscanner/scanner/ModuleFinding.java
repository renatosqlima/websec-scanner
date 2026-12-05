package com.websecscanner.scanner;

import com.websecscanner.finding.Severity;
import java.util.Map;
import java.util.Objects;

/**
 * A problem found by a module.
 *
 * @param checkId catalog key, e.g. {@code headers.hsts-missing}
 * @param evidence what was observed (stored as JSON, never logged)
 * @param fingerprintKey distinguishes several occurrences of the same checkId (e.g. a cookie
 *     name); empty when the check happens once per scan. Must be stable across scans.
 */
public record ModuleFinding(String checkId, Severity severity, Map<String, Object> evidence, String fingerprintKey) {

    public ModuleFinding {
        Objects.requireNonNull(checkId, "checkId");
        Objects.requireNonNull(severity, "severity");
        evidence = evidence == null ? Map.of() : Map.copyOf(evidence);
        fingerprintKey = fingerprintKey == null ? "" : fingerprintKey;
    }

    public static ModuleFinding of(String checkId, Severity severity, Map<String, Object> evidence) {
        return new ModuleFinding(checkId, severity, evidence, "");
    }
}
