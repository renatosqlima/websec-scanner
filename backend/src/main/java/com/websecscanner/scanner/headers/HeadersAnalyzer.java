package com.websecscanner.scanner.headers;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure analysis of the security headers of a response. No I/O, so it is tested with fixtures. */
public final class HeadersAnalyzer {

    public static final String NO_HTTPS = "headers.no-https";
    public static final String HTTPS_REDIRECT_MISSING = "headers.https-redirect-missing";
    public static final String HSTS_MISSING = "headers.hsts-missing";
    public static final String HSTS_WEAK = "headers.hsts-weak";
    public static final String CSP_MISSING = "headers.csp-missing";
    public static final String CSP_UNSAFE = "headers.csp-unsafe";
    public static final String XCTO_MISSING = "headers.x-content-type-options-missing";
    public static final String CLICKJACKING = "headers.clickjacking-protection-missing";
    public static final String REFERRER_MISSING = "headers.referrer-policy-missing";
    public static final String REFERRER_UNSAFE = "headers.referrer-policy-unsafe";
    public static final String PERMISSIONS_MISSING = "headers.permissions-policy-missing";
    public static final String VERSION_EXPOSED = "headers.server-version-exposed";

    public static final Set<String> CHECK_IDS = Set.of(NO_HTTPS, HTTPS_REDIRECT_MISSING, HSTS_MISSING, HSTS_WEAK,
            CSP_MISSING, CSP_UNSAFE, XCTO_MISSING, CLICKJACKING, REFERRER_MISSING, REFERRER_UNSAFE,
            PERMISSIONS_MISSING, VERSION_EXPOSED);

    /** 180 days, a common minimum (the HSTS preload list requires one year). */
    static final long MIN_HSTS_MAX_AGE = 15_552_000L;
    private static final int MAX_EVIDENCE_LENGTH = 500;
    private static final Pattern MAX_AGE = Pattern.compile("(?i)max-age\\s*=\\s*\"?(\\d+)\"?");
    private static final Pattern VERSION = Pattern.compile("\\d+\\.\\d+");
    private static final List<String> VERSION_HEADERS =
            List.of("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator");
    private static final Set<String> REFERRER_TOKENS = Set.of("no-referrer", "no-referrer-when-downgrade", "origin",
            "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url");
    private static final Set<String> UNSAFE_REFERRER = Set.of("unsafe-url", "no-referrer-when-downgrade");

    private HeadersAnalyzer() {
    }

    /**
     * @param url final URL of the page (after redirects)
     * @param headers its response headers
     */
    public static List<ModuleFinding> analyze(URI url, HttpHeaders headers) {
        List<ModuleFinding> findings = new ArrayList<>();
        boolean https = "https".equalsIgnoreCase(url.getScheme());
        if (https) {
            checkHsts(headers, findings);
        } else {
            findings.add(ModuleFinding.of(NO_HTTPS, Severity.HIGH, Map.of("url", url.toString())));
        }
        List<String> csp = headers.allValues("content-security-policy");
        checkCsp(csp, headers, findings);
        checkContentTypeOptions(headers, findings);
        checkClickjacking(csp, headers, findings);
        checkReferrerPolicy(headers, findings);
        if (headers.firstValue("permissions-policy").isEmpty()) {
            findings.add(ModuleFinding.of(PERMISSIONS_MISSING, Severity.INFO, Map.of()));
        }
        checkVersionDisclosure(headers, findings);
        return findings;
    }

    /** The page answered over plain HTTP instead of redirecting to HTTPS. */
    public static Optional<ModuleFinding> analyzeHttpVariant(URI finalUrl, int statusCode) {
        if ("http".equalsIgnoreCase(finalUrl.getScheme()) && statusCode < 400) {
            return Optional.of(ModuleFinding.of(HTTPS_REDIRECT_MISSING, Severity.MEDIUM,
                    Map.of("url", finalUrl.toString(), "status", statusCode)));
        }
        return Optional.empty();
    }

    private static void checkHsts(HttpHeaders headers, List<ModuleFinding> findings) {
        Optional<String> hsts = headers.firstValue("strict-transport-security");
        if (hsts.isEmpty()) {
            findings.add(ModuleFinding.of(HSTS_MISSING, Severity.MEDIUM, Map.of()));
            return;
        }
        Matcher m = MAX_AGE.matcher(hsts.get());
        long maxAge = m.find() ? parseLong(m.group(1)) : 0;
        if (maxAge < MIN_HSTS_MAX_AGE) {
            findings.add(ModuleFinding.of(HSTS_WEAK, Severity.LOW,
                    Map.of("header", truncate(hsts.get()), "maxAge", maxAge, "recommendedMinimum", MIN_HSTS_MAX_AGE)));
        }
    }

    private static void checkCsp(List<String> policies, HttpHeaders headers, List<ModuleFinding> findings) {
        if (policies.isEmpty()) {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("reportOnly", headers.firstValue("content-security-policy-report-only").isPresent());
            findings.add(ModuleFinding.of(CSP_MISSING, Severity.MEDIUM, evidence));
            return;
        }
        // Several policies are all enforced: scripts are restricted if at least one policy is strict.
        List<List<String>> issuesPerPolicy = policies.stream().map(HeadersAnalyzer::scriptIssues).toList();
        if (issuesPerPolicy.stream().allMatch(issues -> !issues.isEmpty())) {
            findings.add(ModuleFinding.of(CSP_UNSAFE, Severity.LOW, Map.of(
                    "policy", truncate(String.join(" | ", policies)),
                    "issues", issuesPerPolicy.getFirst())));
        }
    }

    /** Weaknesses of the script directive of one policy (script-src, falling back to default-src). */
    static List<String> scriptIssues(String policy) {
        Map<String, List<String>> directives = parseCsp(policy);
        List<String> sources = directives.getOrDefault("script-src", directives.get("default-src"));
        if (sources == null) {
            return List.of("no-script-restriction");
        }
        List<String> issues = new ArrayList<>();
        boolean nonceOrHash = sources.stream().anyMatch(s -> s.startsWith("'nonce-") || s.startsWith("'sha"));
        boolean strictDynamic = sources.contains("'strict-dynamic'");
        if (sources.contains("'unsafe-inline'") && !nonceOrHash) {
            issues.add("unsafe-inline");
        }
        if (sources.contains("'unsafe-eval'")) {
            issues.add("unsafe-eval");
        }
        if (!strictDynamic && sources.stream().anyMatch(s -> s.equals("*") || s.equals("https:") || s.equals("http:"))) {
            issues.add("wildcard-source");
        }
        return issues;
    }

    static Map<String, List<String>> parseCsp(String policy) {
        Map<String, List<String>> directives = new LinkedHashMap<>();
        for (String part : policy.split(";")) {
            String[] tokens = part.trim().split("\\s+");
            if (tokens.length == 0 || tokens[0].isEmpty()) {
                continue;
            }
            String name = tokens[0].toLowerCase(Locale.ROOT);
            // Per spec, only the first occurrence of a directive counts.
            directives.putIfAbsent(name, Arrays.stream(tokens).skip(1).map(t -> t.toLowerCase(Locale.ROOT)).toList());
        }
        return directives;
    }

    private static void checkContentTypeOptions(HttpHeaders headers, List<ModuleFinding> findings) {
        boolean nosniff = headers.firstValue("x-content-type-options")
                .map(v -> v.trim().equalsIgnoreCase("nosniff"))
                .orElse(false);
        if (!nosniff) {
            findings.add(ModuleFinding.of(XCTO_MISSING, Severity.LOW, Map.of()));
        }
    }

    private static void checkClickjacking(List<String> policies, HttpHeaders headers, List<ModuleFinding> findings) {
        boolean frameAncestors = policies.stream()
                .map(p -> parseCsp(p).get("frame-ancestors"))
                .anyMatch(sources -> sources != null && !sources.contains("*"));
        boolean xfo = headers.firstValue("x-frame-options")
                .map(v -> v.trim().toLowerCase(Locale.ROOT))
                .filter(v -> v.equals("deny") || v.equals("sameorigin"))
                .isPresent();
        if (!frameAncestors && !xfo) {
            findings.add(ModuleFinding.of(CLICKJACKING, Severity.MEDIUM, Map.of()));
        }
    }

    private static void checkReferrerPolicy(HttpHeaders headers, List<ModuleFinding> findings) {
        List<String> values = headers.allValues("referrer-policy");
        if (values.isEmpty()) {
            findings.add(ModuleFinding.of(REFERRER_MISSING, Severity.INFO, Map.of()));
            return;
        }
        // The last recognized token wins (fallback list).
        String effective = null;
        for (String value : values) {
            for (String token : value.split(",")) {
                String t = token.trim().toLowerCase(Locale.ROOT);
                if (REFERRER_TOKENS.contains(t)) {
                    effective = t;
                }
            }
        }
        if (effective == null) {
            findings.add(ModuleFinding.of(REFERRER_MISSING, Severity.INFO,
                    Map.of("header", truncate(String.join(", ", values)))));
        } else if (UNSAFE_REFERRER.contains(effective)) {
            findings.add(ModuleFinding.of(REFERRER_UNSAFE, Severity.LOW, Map.of("policy", effective)));
        }
    }

    private static void checkVersionDisclosure(HttpHeaders headers, List<ModuleFinding> findings) {
        for (String name : VERSION_HEADERS) {
            for (String value : headers.allValues(name)) {
                if (VERSION.matcher(value).find()) {
                    findings.add(new ModuleFinding(VERSION_EXPOSED, Severity.LOW,
                            Map.of("header", name, "value", truncate(value)), name));
                    break;
                }
            }
        }
    }

    private static long parseLong(String digits) {
        try {
            return Long.parseLong(digits);
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE; // absurdly long max-age: not weak
        }
    }

    private static String truncate(String value) {
        return value.length() <= MAX_EVIDENCE_LENGTH ? value : value.substring(0, MAX_EVIDENCE_LENGTH) + "…";
    }
}
