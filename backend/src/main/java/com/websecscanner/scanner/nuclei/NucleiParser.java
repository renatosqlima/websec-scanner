package com.websecscanner.scanner.nuclei;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Turns Nuclei's JSONL ({@code -jsonl -omit-raw -omit-template}) into findings. Nuclei has
 * thousands of templates, so they are grouped into a few catalog entries by their tags; the
 * template name and what matched go to the evidence. Technology detections become a single INFO
 * finding listing what was identified.
 */
public final class NucleiParser {

    public static final String KNOWN_CVE = "nuclei.known-cve";
    public static final String EXPOSED_PANEL = "nuclei.exposed-panel";
    public static final String EXPOSED_DATA = "nuclei.exposed-data";
    public static final String MISCONFIGURATION = "nuclei.misconfiguration";
    public static final String TECHNOLOGY = "nuclei.technology";
    public static final String OTHER = "nuclei.other";
    public static final Set<String> CHECK_IDS =
            Set.of(KNOWN_CVE, EXPOSED_PANEL, EXPOSED_DATA, MISCONFIGURATION, TECHNOLOGY, OTHER);

    static final int MAX_FINDINGS = 200;
    static final int MAX_TECHNOLOGIES = 50;
    static final int MAX_EXTRACTED = 5;
    static final int MAX_TEXT_CHARS = 300;
    private static final Set<String> DATA_TAGS =
            Set.of("exposure", "listing", "backup", "logs", "disclosure", "debug", "config", "files");
    /** Templates that repeat what our own modules check (headers, cookies, TLS). Also excluded by -exclude-id. */
    public static final Set<String> DUPLICATE_TEMPLATES = Set.of("http-missing-security-headers",
            "cookies-without-secure", "cookies-without-httponly", "cookies-without-samesite", "missing-hsts",
            "missing-csp", "x-frame-options-missing");
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    private NucleiParser() {
    }

    public static List<ModuleFinding> parse(String jsonl) throws ScannerException {
        Map<String, ModuleFinding> byKey = new LinkedHashMap<>();
        Set<String> technologies = new LinkedHashSet<>();
        for (String line : jsonl.split("\n")) {
            if (line.isBlank()) {
                continue;
            }
            JsonNode result;
            try {
                result = MAPPER.readTree(line);
            } catch (JacksonException e) {
                throw new ScannerException("Nuclei output is not JSONL", e);
            }
            if (result == null || !result.has("info")) {
                continue;
            }
            JsonNode info = result.path("info");
            if (DUPLICATE_TEMPLATES.contains(result.path("template-id").asString(""))) {
                continue;
            }
            Set<String> tags = tags(info.path("tags"));
            String template = templateKey(result);
            String checkId = checkId(tags, info, template);
            if (checkId.equals(TECHNOLOGY)) {
                if (technologies.size() < MAX_TECHNOLOGIES) {
                    technologies.add(technologyName(result, info));
                }
                continue;
            }
            String matcher = result.path("matcher-name").asString("");
            String key = template + (matcher.isEmpty() ? "" : ":" + matcher);
            if (byKey.size() < MAX_FINDINGS) {
                byKey.putIfAbsent(key, new ModuleFinding(checkId, severity(info.path("severity").asString("")),
                        evidence(result, info, template, matcher), key));
            }
        }
        List<ModuleFinding> findings = new ArrayList<>(byKey.values());
        if (!technologies.isEmpty()) {
            findings.add(ModuleFinding.of(TECHNOLOGY, Severity.INFO,
                    Map.of("technologies", List.copyOf(technologies))));
        }
        return List.copyOf(findings);
    }

    static String checkId(Set<String> tags, JsonNode info, String template) {
        if (!info.path("classification").path("cve-id").isEmpty() || tags.contains("cve")) {
            return KNOWN_CVE;
        }
        if (tags.contains("tech") || template.startsWith("http/technologies/")) {
            return TECHNOLOGY;
        }
        if (tags.contains("panel")) {
            return EXPOSED_PANEL;
        }
        if (tags.stream().anyMatch(DATA_TAGS::contains) || template.startsWith("http/exposures/")) {
            return EXPOSED_DATA;
        }
        if (tags.contains("misconfig") || template.startsWith("http/misconfiguration/")) {
            return MISCONFIGURATION;
        }
        return OTHER;
    }

    static Severity severity(String value) {
        return switch (value.toLowerCase(Locale.ROOT)) {
            case "critical" -> Severity.CRITICAL;
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low" -> Severity.LOW;
            default -> Severity.INFO;
        };
    }

    /**
     * Stable id of the template: its path without extension. Nuclei replaces {@code template-id}
     * with a {@code cluster-<hash>} when it merges similar templates, so the id alone is not stable.
     */
    static String templateKey(JsonNode result) {
        String path = result.path("template").asString("");
        if (path.isEmpty()) {
            // With -omit-template only the absolute path comes: keep it relative to the templates dir.
            String absolute = result.path("template-path").asString("");
            int http = absolute.lastIndexOf("/http/");
            path = http < 0 ? "" : absolute.substring(http + 1);
        }
        if (!path.isEmpty()) {
            return path.endsWith(".yaml") ? path.substring(0, path.length() - 5) : path;
        }
        return result.path("template-id").asString("unknown");
    }

    private static Set<String> tags(JsonNode node) {
        Set<String> tags = new LinkedHashSet<>();
        if (node.isArray()) {
            node.forEach(t -> tags.add(t.asString().toLowerCase(Locale.ROOT)));
        } else if (node.isString()) {
            for (String t : node.asString().split(",")) {
                tags.add(t.trim().toLowerCase(Locale.ROOT));
            }
        }
        return tags;
    }

    private static String technologyName(JsonNode result, JsonNode info) {
        String matcher = result.path("matcher-name").asString("");
        String name = matcher.isEmpty() ? info.path("name").asString("") : matcher;
        List<String> extracted = strings(result.path("extracted-results"), 1);
        return truncate(extracted.isEmpty() ? name : name + " " + extracted.getFirst());
    }

    private static Map<String, Object> evidence(JsonNode result, JsonNode info, String template, String matcher) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("name", truncate(info.path("name").asString(template)));
        e.put("template", template);
        e.put("matchedAt", truncate(result.path("matched-at").asString("")));
        if (!matcher.isEmpty()) {
            e.put("matcher", truncate(matcher));
        }
        List<String> extracted = strings(result.path("extracted-results"), MAX_EXTRACTED);
        if (!extracted.isEmpty()) {
            e.put("extracted", extracted);
        }
        List<String> cves = strings(info.path("classification").path("cve-id"), 10);
        if (!cves.isEmpty()) {
            e.put("cves", cves.stream().map(c -> c.toUpperCase(Locale.ROOT)).toList());
        }
        JsonNode cvss = info.path("classification").path("cvss-score");
        if (cvss.isNumber()) {
            e.put("cvss", cvss.asDouble());
        }
        String description = info.path("description").asString("").strip();
        if (!description.isEmpty()) {
            e.put("description", truncate(description));
        }
        List<String> references = strings(info.path("reference"), 3);
        if (!references.isEmpty()) {
            e.put("references", references);
        }
        return e;
    }

    private static List<String> strings(JsonNode node, int max) {
        List<String> values = new ArrayList<>();
        if (node.isArray()) {
            for (JsonNode n : node) {
                if (values.size() >= max) {
                    break;
                }
                String v = n.asString("").strip();
                if (!v.isEmpty()) {
                    values.add(truncate(v));
                }
            }
        } else if (node.isString() && !node.asString().isBlank()) {
            values.add(truncate(node.asString().strip()));
        }
        return values;
    }

    private static String truncate(String value) {
        return value.length() > MAX_TEXT_CHARS ? value.substring(0, MAX_TEXT_CHARS - 1) + "…" : value;
    }
}
