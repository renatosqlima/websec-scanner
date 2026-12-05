package com.websecscanner.finding;

import java.util.List;
import java.util.Map;

/** One entry of the pt-BR findings catalog (findings/&lt;checkId&gt;.yml). */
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
        remediation = remediation == null ? Map.of() : Map.copyOf(remediation);
        references = references == null ? List.of() : List.copyOf(references);
    }
}
