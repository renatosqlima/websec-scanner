package com.websecscanner.scan;

import com.websecscanner.finding.CatalogEntry;
import com.websecscanner.finding.Finding;
import com.websecscanner.finding.Severity;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** A finding with its pt-BR texts from the catalog. */
public record FindingResponse(
        UUID id,
        String module,
        String checkId,
        Severity severity,
        String owaspCategory,
        String title,
        String description,
        String impact,
        Map<String, String> remediation,
        List<String> references,
        Map<String, Object> evidence) {

    static FindingResponse from(Finding f, CatalogEntry entry) {
        return new FindingResponse(
                f.getId(), f.getModule(), f.getCheckId(), f.getSeverity(), f.getOwaspCategory(),
                entry == null ? f.getCheckId() : entry.title(),
                entry == null ? null : entry.description(),
                entry == null ? null : entry.impact(),
                entry == null ? Map.of() : entry.remediation(),
                entry == null ? List.of() : entry.references(),
                f.getEvidence());
    }
}
