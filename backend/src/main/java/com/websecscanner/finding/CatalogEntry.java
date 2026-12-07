package com.websecscanner.finding;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** One entry of the findings catalog in one language (see {@link FindingCatalog}). */
public record CatalogEntry(
        String checkId,
        Severity severity,
        String owasp,
        String title,
        String description,
        String impact,
        Map<String, String> remediation,
        List<String> references) {

    public CatalogEntry {
        // Keeps the YAML order (the report shows the remediations in the order they were written).
        remediation = remediation == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(remediation));
        references = references == null ? List.of() : List.copyOf(references);
    }
}
