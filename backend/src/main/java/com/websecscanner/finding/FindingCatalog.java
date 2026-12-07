package com.websecscanner.finding;

import java.io.IOException;
import java.io.InputStream;
import com.websecscanner.i18n.Languages;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Titles, explanations, impact and remediation of every checkId. The base entry
 * ({@code findings/<checkId>.yml}, pt-BR) holds the severity, category and references; the English
 * texts are in {@code findings/en/<checkId>.yml}, which overrides title, description, impact and
 * any remediation whose text is prose. Loaded once at startup; an invalid or missing entry stops
 * the app.
 */
@Component
public class FindingCatalog {

    private static final Pattern OWASP = Pattern.compile("A(0[1-9]|10):2025");
    private static final String LOCATION = "classpath*:findings/*.yml";
    private static final String ENGLISH_LOCATION = "classpath*:findings/en/*.yml";

    private final Map<String, CatalogEntry> entries;
    private final Map<String, CatalogEntry> english;

    public FindingCatalog() throws IOException {
        this.entries = load();
        this.english = loadEnglish(entries);
    }

    /** The entry in English (the default language). */
    public Optional<CatalogEntry> find(String checkId) {
        return find(checkId, Languages.ENGLISH);
    }

    public Optional<CatalogEntry> find(String checkId, Locale locale) {
        Map<String, CatalogEntry> texts = Languages.isPortuguese(locale) ? entries : english;
        return Optional.ofNullable(texts.get(checkId));
    }

    public String owaspCategory(String checkId) {
        return find(checkId).map(CatalogEntry::owasp).orElse(null);
    }

    public Map<String, CatalogEntry> all() {
        return Map.copyOf(english);
    }

    /** The English texts of one checkId: same keys as the entry, only the prose. */
    record EnglishText(String checkId, String title, String description, String impact, Map<String, String> remediation) {}

    private static Map<String, CatalogEntry> loadEnglish(Map<String, CatalogEntry> base) throws IOException {
        YAMLMapper mapper = YAMLMapper.builder()
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
        Map<String, CatalogEntry> result = new HashMap<>();
        for (Resource resource : new PathMatchingResourcePatternResolver().getResources(ENGLISH_LOCATION)) {
            String file = resource.getFilename();
            String where = "findings/en/" + file + ": ";
            EnglishText text;
            try (InputStream in = resource.getInputStream()) {
                text = mapper.readValue(in, EnglishText.class);
            }
            CatalogEntry entry = text.checkId() == null ? null : base.get(text.checkId());
            if (entry == null || !file.equals(text.checkId() + ".yml")) {
                throw new IllegalStateException(where + "checkId must match the file name and a base entry");
            }
            if (isBlank(text.title()) || isBlank(text.description()) || isBlank(text.impact())) {
                throw new IllegalStateException(where + "title, description and impact are required");
            }
            Map<String, String> remediation = new LinkedHashMap<>(entry.remediation());
            Map<String, String> overrides = text.remediation() == null ? Map.of() : text.remediation();
            if (!remediation.keySet().containsAll(overrides.keySet())) {
                throw new IllegalStateException(where + "remediation keys must exist in the base entry");
            }
            remediation.putAll(overrides);
            result.put(entry.checkId(), new CatalogEntry(entry.checkId(), entry.severity(), entry.owasp(),
                    text.title(), text.description(), text.impact(), remediation, entry.references()));
        }
        for (String checkId : base.keySet()) {
            if (!result.containsKey(checkId)) {
                throw new IllegalStateException("findings/en/" + checkId + ".yml is missing");
            }
        }
        return Map.copyOf(result);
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
