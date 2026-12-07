package com.websecscanner.scan;

import com.websecscanner.finding.CatalogEntry;
import com.websecscanner.finding.Finding;
import com.websecscanner.finding.Severity;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** A finding with its texts from the catalog, in the request language. */
public record FindingResponse(
        @Schema(requiredMode = RequiredMode.REQUIRED) UUID id,
        @Schema(requiredMode = RequiredMode.REQUIRED) String module,
        @Schema(requiredMode = RequiredMode.REQUIRED) String checkId,
        @Schema(requiredMode = RequiredMode.REQUIRED) Severity severity,
        String owaspCategory,
        @Schema(requiredMode = RequiredMode.REQUIRED) String title,
        String description,
        String impact,
        @Schema(requiredMode = RequiredMode.REQUIRED) Map<String, String> remediation,
        @Schema(requiredMode = RequiredMode.REQUIRED) List<String> references,
        @Schema(requiredMode = RequiredMode.REQUIRED) Map<String, Object> evidence,
        @Schema(description = "Em relação ao scan anterior do mesmo site; nulo sem comparação") FindingChange change) {

    static FindingResponse from(Finding f, CatalogEntry entry) {
        return from(f, entry, null);
    }

    static FindingResponse from(Finding f, CatalogEntry entry, FindingChange change) {
        return new FindingResponse(
                f.getId(), f.getModule(), f.getCheckId(), f.getSeverity(), f.getOwaspCategory(),
                entry == null ? f.getCheckId() : entry.title(),
                entry == null ? null : entry.description(),
                entry == null ? null : entry.impact(),
                entry == null ? Map.of() : entry.remediation(),
                entry == null ? List.of() : entry.references(),
                f.getEvidence(),
                change);
    }
}
