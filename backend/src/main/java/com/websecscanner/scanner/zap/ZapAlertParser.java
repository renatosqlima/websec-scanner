package com.websecscanner.scanner.zap;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;

/**
 * Turns ZAP alerts ({@code core/view/alerts}) into findings. Our rules decide what counts: the
 * active scan rules are grouped by kind of attack, and ZAP's passive alerts that repeat what the
 * headers and cookies modules already check are dropped. Low-confidence and false-positive alerts
 * are ignored. A high-risk SQL or code injection is CRITICAL.
 */
public final class ZapAlertParser {

    public static final String SQL_INJECTION = "zap.sql-injection";
    public static final String XSS = "zap.xss";
    public static final String CODE_INJECTION = "zap.code-injection";
    public static final String PATH_TRAVERSAL = "zap.path-traversal";
    public static final String OPEN_REDIRECT = "zap.open-redirect";
    public static final String OTHER = "zap.other";
    public static final Set<String> CHECK_IDS =
            Set.of(SQL_INJECTION, XSS, CODE_INJECTION, PATH_TRAVERSAL, OPEN_REDIRECT, OTHER);

    private static final Map<String, String> BY_PLUGIN = byPlugin();
    /**
     * Other rules worth reporting from Medium risk up: active information-leak and CRLF rules, and
     * the passive CORS check (10098), which no other module covers.
     */
    private static final Set<String> ACTIVE_OTHER = Set.of("10098", "0", "10045", "20017", "40003", "40008", "40028",
            "40029", "40032", "40034", "40035", "40042", "10047", "10058", "90026", "90029");
    static final int MAX_FINDINGS = 200;
    static final int MAX_TEXT_CHARS = 300;

    private ZapAlertParser() {
    }

    private static Map<String, String> byPlugin() {
        Map<String, String> map = new LinkedHashMap<>();
        for (String id : List.of("40018", "40019", "40020", "40021", "40022", "40024", "40027", "90018")) {
            map.put(id, SQL_INJECTION);
        }
        for (String id : List.of("40012", "40014", "40016", "40017", "40026")) {
            map.put(id, XSS);
        }
        for (String id : List.of("90019", "90020", "90037", "40048", "10048", "20018", "40043", "40045", "90035",
                "90036", "90017", "90021", "90023", "40009")) {
            map.put(id, CODE_INJECTION);
        }
        map.put("6", PATH_TRAVERSAL);
        map.put("7", PATH_TRAVERSAL);
        map.put("20019", OPEN_REDIRECT);
        return Map.copyOf(map);
    }

    /**
     * @param alerts the {@code alerts} array of the API response
     * @param origin {@code scheme://host[:port]} of the target: alerts of other sites are ignored
     */
    public static List<ModuleFinding> parse(JsonNode alerts, String origin) {
        Map<String, ModuleFinding> byKey = new LinkedHashMap<>();
        Map<String, Integer> occurrences = new LinkedHashMap<>();
        for (JsonNode alert : alerts) {
            String url = alert.path("url").asString("");
            if (!sameOrigin(url, origin) || !trusted(alert.path("confidence").asString(""))) {
                continue;
            }
            String pluginId = alert.path("pluginId").asString("");
            Severity risk = risk(alert.path("risk").asString(""));
            String checkId = checkId(pluginId, risk);
            if (checkId == null) {
                continue;
            }
            Severity severity = risk == Severity.HIGH && (checkId.equals(SQL_INJECTION) || checkId.equals(CODE_INJECTION))
                    ? Severity.CRITICAL : risk;
            String param = alert.path("param").asString("");
            // Attacks are reported per endpoint and parameter. Other alerts (e.g. CORS) usually repeat
            // on every page: one finding per rule, with how many places it was seen.
            String key = checkId.equals(OTHER)
                    ? pluginId
                    : pluginId + ":" + path(url) + (param.isEmpty() ? "" : ":" + param);
            occurrences.merge(key, 1, Integer::sum);
            if (byKey.size() < MAX_FINDINGS) {
                byKey.putIfAbsent(key, new ModuleFinding(checkId, severity, evidence(alert, url, param), key));
            }
        }
        List<ModuleFinding> findings = new ArrayList<>();
        for (ModuleFinding f : byKey.values()) {
            int count = occurrences.getOrDefault(f.fingerprintKey(), 1);
            if (count > 1) {
                Map<String, Object> evidence = new LinkedHashMap<>(f.evidence());
                evidence.put("occurrences", count);
                f = new ModuleFinding(f.checkId(), f.severity(), evidence, f.fingerprintKey());
            }
            findings.add(f);
        }
        return List.copyOf(findings);
    }

    static String checkId(String pluginId, Severity risk) {
        String mapped = BY_PLUGIN.get(pluginId);
        if (mapped != null) {
            return risk == Severity.INFO ? null : mapped;
        }
        if (risk == Severity.HIGH || (risk == Severity.MEDIUM && ACTIVE_OTHER.contains(pluginId))) {
            return OTHER;
        }
        return null; // passive noise, mostly covered by the headers and cookies modules
    }

    static Severity risk(String value) {
        return switch (value.toLowerCase(Locale.ROOT)) {
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low" -> Severity.LOW;
            default -> Severity.INFO;
        };
    }

    private static boolean trusted(String confidence) {
        String c = confidence.toLowerCase(Locale.ROOT);
        return c.equals("medium") || c.equals("high") || c.equals("confirmed");
    }

    static boolean sameOrigin(String url, String origin) {
        return url.equals(origin) || url.startsWith(origin + "/") || url.startsWith(origin + "?");
    }

    private static String path(String url) {
        try {
            String p = new URI(url).getRawPath();
            return p == null || p.isEmpty() ? "/" : p;
        } catch (URISyntaxException e) {
            int q = url.indexOf('?');
            return q < 0 ? url : url.substring(0, q);
        }
    }

    private static Map<String, Object> evidence(JsonNode alert, String url, String param) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("name", truncate(alert.path("name").asString(alert.path("alert").asString(""))));
        e.put("url", truncate(url));
        e.put("method", alert.path("method").asString(""));
        if (!param.isEmpty()) {
            e.put("param", truncate(param));
        }
        putIfPresent(e, "attack", alert.path("attack").asString(""));
        putIfPresent(e, "evidence", alert.path("evidence").asString(""));
        e.put("confidence", alert.path("confidence").asString(""));
        putIfPresent(e, "cwe", alert.path("cweid").asString(""));
        e.put("pluginId", alert.path("pluginId").asString(""));
        return e;
    }

    private static void putIfPresent(Map<String, Object> e, String key, String value) {
        if (!value.isBlank() && !value.equals("-1") && !value.equals("0")) {
            e.put(key, truncate(value));
        }
    }

    private static String truncate(String value) {
        return value.length() > MAX_TEXT_CHARS ? value.substring(0, MAX_TEXT_CHARS - 1) + "…" : value;
    }

    /** {@code scheme://host[:port]}, the form ZAP uses in alert URLs (default ports omitted). */
    static String origin(URI uri) {
        int port = uri.getPort();
        boolean defaultPort = port == -1 || ("https".equals(uri.getScheme()) && port == 443)
                || ("http".equals(uri.getScheme()) && port == 80);
        return uri.getScheme() + "://" + uri.getHost() + (defaultPort ? "" : ":" + port);
    }
}
