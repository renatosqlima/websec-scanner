package com.websecscanner.scanner.safebrowsing;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads a Safe Browsing v5 {@code urls:search} response: {@code {"threats": [{"url", "threatTypes"}],
 * "cacheDuration"}}. No threats (an empty or missing list) means the site is not on Google's lists.
 * A listed site is one finding with every threat type and matched URL.
 */
final class SafeBrowsingParser {

    static final String CHECK_ID = "safe-browsing.listed";
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    /** pt-BR names of the v5 threat types. */
    static final Map<String, String> THREAT_LABEL = Map.of(
            "MALWARE", "Malware",
            "SOCIAL_ENGINEERING", "Engenharia social (phishing)",
            "UNWANTED_SOFTWARE", "Software indesejado",
            "POTENTIALLY_HARMFUL_APPLICATION", "Aplicativo potencialmente nocivo");

    private SafeBrowsingParser() {
    }

    static List<ModuleFinding> parse(String json) throws ScannerException {
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JacksonException e) {
            throw new ScannerException("Resposta ilegível do Safe Browsing", e);
        }
        if (root == null || !root.isObject()) {
            throw new ScannerException("Resposta inesperada do Safe Browsing");
        }
        TreeSet<String> types = new TreeSet<>();
        TreeSet<String> urls = new TreeSet<>();
        for (JsonNode threat : root.path("threats")) {
            urls.add(threat.path("url").asString(""));
            threat.path("threatTypes").forEach(t -> types.add(t.asString("")));
        }
        types.remove("");
        urls.remove("");
        if (types.isEmpty()) {
            return List.of();
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("threatTypes", List.copyOf(types));
        evidence.put("threats", types.stream().map(t -> THREAT_LABEL.getOrDefault(t, t)).toList());
        evidence.put("urls", List.copyOf(urls));
        return List.of(new ModuleFinding(CHECK_ID, Severity.CRITICAL, evidence, ""));
    }
}
