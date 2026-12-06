package com.websecscanner.finding;

import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Titles, explanations, impact and remediation of every checkId, in pt-BR. Loaded once at startup
 * from {@code classpath:findings/*.yml}; an invalid entry stops the app.
 */
@Component
public class FindingCatalog {

    private static final Pattern OWASP = Pattern.compile("A(0[1-9]|10):2025");
    private static final String LOCATION = "classpath*:findings/*.yml";

    private final Map<String, CatalogEntry> entries;

    public FindingCatalog() throws IOException {
        this.entries = load();
    }

    public Optional<CatalogEntry> find(String checkId) {
        return Optional.ofNullable(entries.get(checkId));
    }

    public String owaspCategory(String checkId) {
        return find(checkId).map(CatalogEntry::owasp).orElse(null);
    }

    public Map<String, CatalogEntry> all() {
        return Map.copyOf(entries);
    }

    private static Map<String, CatalogEntry> load() throws IOException {
        YAMLMapper mapper = YAMLMapper.builder()
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
        Map<String, CatalogEntry> result = new HashMap<>();
        for (Resource resource : new PathMatchingResourcePatternResolver().getResources(LOCATION)) {
            String file = resource.getFilename();
            CatalogEntry entry;
            try (InputStream in = resource.getInputStream()) {
                entry = mapper.readValue(in, CatalogEntry.class);
            }
            validate(file, entry);
            if (result.put(entry.checkId(), entry) != null) {
                throw new IllegalStateException("Duplicate checkId in findings catalog: " + entry.checkId());
            }
        }
        return Map.copyOf(result);
    }

    private static void validate(String file, CatalogEntry e) {
        String where = "findings/" + file + ": ";
        if (e.checkId() == null || !file.equals(e.checkId() + ".yml")) {
            throw new IllegalStateException(where + "checkId must match the file name");
        }
        if (e.severity() == null) {
            throw new IllegalStateException(where + "severity is required");
        }
        // Informational quality checks (Lighthouse) are outside the OWASP Top 10; anything that
        // costs points must have a category.
        boolean owaspOptional = e.severity() == Severity.INFO && e.owasp() == null;
        if (!owaspOptional && (e.owasp() == null || !OWASP.matcher(e.owasp()).matches())) {
            throw new IllegalStateException(where + "owasp must look like A02:2025");
        }
        if (isBlank(e.title()) || isBlank(e.description()) || isBlank(e.impact()) || e.remediation().isEmpty()) {
            throw new IllegalStateException(where + "title, description, impact and remediation are required");
        }
        if (e.references().stream().anyMatch(ref -> !ref.startsWith("https://"))) {
            throw new IllegalStateException(where + "references must be https URLs");
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
