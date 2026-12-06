package com.websecscanner.scan;

import com.websecscanner.finding.Finding;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Compares the findings of two scans by fingerprint (module + checkId + fingerprintKey, stable
 * between scans). A module that failed in either scan proves nothing: its findings get no change
 * and its old findings are not reported as fixed.
 */
final class FindingDiff {

    record Result(Map<UUID, FindingChange> changes, List<Finding> fixed, Set<String> skippedModules) {
    }

    private FindingDiff() {
    }

    static Result of(List<Finding> current, Map<String, String> currentErrors,
            List<Finding> previous, Map<String, String> previousErrors) {
        Set<String> skipped = new TreeSet<>(currentErrors.keySet());
        skipped.addAll(previousErrors.keySet());

        Set<String> before = new HashSet<>();
        previous.forEach(f -> before.add(f.getFingerprint()));
        Set<String> now = new HashSet<>();
        current.forEach(f -> now.add(f.getFingerprint()));

        Map<UUID, FindingChange> changes = new LinkedHashMap<>();
        for (Finding f : current) {
            if (!skipped.contains(f.getModule())) {
                changes.put(f.getId(), before.contains(f.getFingerprint()) ? FindingChange.PERSISTENT : FindingChange.NEW);
            }
        }
        List<Finding> fixed = previous.stream()
                .filter(f -> !skipped.contains(f.getModule()) && !now.contains(f.getFingerprint()))
                .toList();
        return new Result(changes, fixed, skipped);
    }
}
