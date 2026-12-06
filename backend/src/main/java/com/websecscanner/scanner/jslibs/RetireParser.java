package com.websecscanner.scanner.jslibs;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ScannerException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads the JSON of retire.js ({@code --outputformat json}). Only vulnerable components are listed
 * there (no {@code --verbose}). The severity comes from the advisory; a component gets the highest
 * severity among its vulnerabilities.
 */
public final class RetireParser {

    static final int MAX_SUMMARY_CHARS = 300;
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    /** A vulnerable component found in one scanned file. */
    public record Detection(String file, String component, String version, List<Vulnerability> vulnerabilities) {

        public Severity severity() {
            return vulnerabilities.stream().map(Vulnerability::severity)
                    .min(Enum::compareTo) // CRITICAL is the first constant
                    .orElse(Severity.INFO);
        }
    }

    /** @param fixedIn first version without the problem ({@code below} in retire.js), when known */
    public record Vulnerability(Severity severity, String summary, List<String> cves, String fixedIn, String reference) {
    }

    private RetireParser() {
    }

    public static List<Detection> parse(String json) throws ScannerException {
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JacksonException e) {
            throw new ScannerException("retire.js output is not JSON", e);
        }
        if (root == null || !root.isObject() || !root.path("data").isArray()) {
            throw new ScannerException("retire.js output has no data");
        }
        if (root.path("errors").isArray() && !root.path("errors").isEmpty()) {
            // e.g. the vulnerability repository could not be downloaded: no data would look like "all clear".
            throw new ScannerException("retire.js reported errors");
        }
        List<Detection> detections = new ArrayList<>();
        for (JsonNode file : root.path("data")) {
            String path = file.path("file").asString("");
            for (JsonNode result : file.path("results")) {
                List<Vulnerability> vulns = new ArrayList<>();
                for (JsonNode v : result.path("vulnerabilities")) {
                    vulns.add(vulnerability(v));
                }
                if (!vulns.isEmpty()) {
                    detections.add(new Detection(path, result.path("component").asString("desconhecido"),
                            result.path("version").asString(""), List.copyOf(vulns)));
                }
            }
        }
        return List.copyOf(detections);
    }

    private static Vulnerability vulnerability(JsonNode v) {
        JsonNode ids = v.path("identifiers");
        List<String> cves = new ArrayList<>();
        ids.path("CVE").forEach(c -> cves.add(c.asString()));
        String summary = ids.path("summary").asString("");
        if (summary.length() > MAX_SUMMARY_CHARS) {
            summary = summary.substring(0, MAX_SUMMARY_CHARS - 1) + "…";
        }
        String fixedIn = v.path("below").asString(null);
        String reference = v.path("info").isArray() && !v.path("info").isEmpty()
                ? v.path("info").get(0).asString() : null;
        return new Vulnerability(severity(v.path("severity").asString("")), summary, List.copyOf(cves), fixedIn,
                reference);
    }

    static Severity severity(String value) {
        return switch (value.toLowerCase(Locale.ROOT)) {
            case "critical" -> Severity.CRITICAL;
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low" -> Severity.LOW;
            default -> Severity.LOW; // unknown or missing: still a known vulnerability
        };
    }
}
