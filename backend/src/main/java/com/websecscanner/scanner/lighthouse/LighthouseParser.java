package com.websecscanner.scanner.lighthouse;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads a Lighthouse report, as PageSpeed Insights returns it ({@code lighthouseResult}) or as the
 * CLI writes it. The result is one INFO finding with the four category scores (0 to 100), the main
 * load metrics and the failed audits of accessibility, best practices and SEO. INFO on purpose:
 * performance and accessibility are reported next to the security grade, never in it.
 */
final class LighthouseParser {

    static final String CHECK_ID = "lighthouse.scores";
    static final int MAX_AUDITS_PER_CATEGORY = 8;

    /** Lighthouse category id → evidence key. */
    static final Map<String, String> CATEGORIES = Map.of(
            "performance", "performance",
            "accessibility", "accessibility",
            "best-practices", "bestPractices",
            "seo", "seo");

    /** Lighthouse audit id → evidence key (Core Web Vitals and friends). */
    static final Map<String, String> METRICS = Map.of(
            "first-contentful-paint", "fcp",
            "largest-contentful-paint", "lcp",
            "total-blocking-time", "tbt",
            "cumulative-layout-shift", "cls",
            "speed-index", "speedIndex");

    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    private LighthouseParser() {
    }

    static List<ModuleFinding> parse(String json) throws ScannerException {
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JacksonException e) {
            throw new ScannerException("Resposta ilegível do PageSpeed Insights", e);
        }
        JsonNode report = root.has("lighthouseResult") ? root.path("lighthouseResult") : root;
        if (report.hasNonNull("runtimeError") && !report.path("runtimeError").path("code").asString("").isEmpty()) {
            // e.g. the page did not load in Google's browser: an error, not "no problems".
            throw new ScannerException("O Lighthouse não conseguiu analisar a página");
        }
        JsonNode categories = report.path("categories");
        JsonNode audits = report.path("audits");
        if (!categories.isObject() || categories.isEmpty()) {
            throw new ScannerException("Relatório do Lighthouse sem categorias");
        }

        Map<String, Object> scores = new LinkedHashMap<>();
        Map<String, Object> failing = new LinkedHashMap<>();
        for (String id : List.of("performance", "accessibility", "best-practices", "seo")) {
            JsonNode category = categories.path(id);
            if (!category.path("score").isNumber()) {
                continue;
            }
            String key = CATEGORIES.get(id);
            scores.put(key, (int) Math.round(category.path("score").asDouble() * 100));
            if (!id.equals("performance")) {
                List<String> titles = failedAudits(category, audits);
                if (!titles.isEmpty()) {
                    failing.put(key, titles);
                }
            }
        }
        Map<String, Object> metrics = new LinkedHashMap<>();
        for (String id : List.of("first-contentful-paint", "largest-contentful-paint", "total-blocking-time",
                "cumulative-layout-shift", "speed-index")) {
            // Lighthouse separates number and unit with a no-break space.
            String value = audits.path(id).path("displayValue").asString("").replace('\u00a0', ' ');
            if (!value.isEmpty()) {
                metrics.put(METRICS.get(id), value);
            }
        }

        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("url", report.path("finalDisplayedUrl").asString(report.path("requestedUrl").asString("")));
        evidence.put("formFactor", report.path("configSettings").path("formFactor").asString("mobile"));
        evidence.put("scores", scores);
        evidence.put("metrics", metrics);
        evidence.put("failing", failing);
        evidence.put("lighthouseVersion", report.path("lighthouseVersion").asString(""));
        return List.of(new ModuleFinding(CHECK_ID, Severity.INFO, evidence, ""));
    }

    /** Weighted audits that did not pass (score below 0.9), worst first, by title. */
    private static List<String> failedAudits(JsonNode category, JsonNode audits) {
        record Failed(String title, double score) {
        }
        List<Failed> failed = new ArrayList<>();
        for (JsonNode ref : category.path("auditRefs")) {
            JsonNode audit = audits.path(ref.path("id").asString(""));
            if (ref.path("weight").asDouble(0) > 0 && audit.path("score").isNumber() && audit.path("score").asDouble() < 0.9) {
                failed.add(new Failed(audit.path("title").asString(ref.path("id").asString("")), audit.path("score").asDouble()));
            }
        }
        return failed.stream()
                .sorted((a, b) -> Double.compare(a.score(), b.score()))
                .limit(MAX_AUDITS_PER_CATEGORY)
                .map(Failed::title)
                .toList();
    }
}
