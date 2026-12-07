package com.websecscanner.scanner.waf;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Recognizes CDNs and WAFs by the headers and cookie names of the page response, the way a browser
 * would see them. Nothing is sent to provoke the WAF. The evidence keeps only header and cookie
 * names, never their values.
 */
public final class WafDetector {

    public static final String DETECTED = "waf.detected";
    public static final String NOT_DETECTED = "waf.not-detected";

    /** CDN delivers and caches; WAF filters attacks; some providers do both by default. */
    public enum Kind { CDN, WAF, CDN_WAF }

    /** A signal: a header (with an optional value test) or a cookie name prefix. */
    record Signal(String label, Predicate<Response> matches) {
    }

    record Provider(String name, Kind kind, List<Signal> signals) {
    }

    /** The parts of the response the signals read: lowercase header names to values, cookie names. */
    record Response(Map<String, List<String>> headers, Set<String> cookies) {

        boolean has(String header) {
            return headers.containsKey(header);
        }

        boolean valueContains(String header, String text) {
            return headers.getOrDefault(header, List.of()).stream()
                    .anyMatch(v -> v.toLowerCase(Locale.ROOT).contains(text));
        }

        boolean cookieStartsWith(String prefix) {
            String p = prefix.toLowerCase(Locale.ROOT);
            return cookies.stream().anyMatch(c -> c.startsWith(p));
        }
    }

    private static Signal header(String name) {
        return new Signal(name, r -> r.has(name));
    }

    private static Signal headerValue(String name, String text) {
        return new Signal(name + ": " + text, r -> r.valueContains(name, text));
    }

    private static Signal cookie(String prefix) {
        return new Signal("cookie " + prefix, r -> r.cookieStartsWith(prefix));
    }

    static final List<Provider> PROVIDERS = List.of(
            new Provider("Cloudflare", Kind.CDN_WAF, List.of(header("cf-ray"), headerValue("server", "cloudflare"),
                    cookie("__cf_bm"), cookie("cf_clearance"))),
            new Provider("Akamai", Kind.CDN_WAF, List.of(header("akamai-grn"), header("x-akamai-transformed"),
                    header("x-akamai-request-id"), headerValue("server", "akamaighost"), cookie("ak_bmsc"),
                    cookie("akaas_"))),
            new Provider("Imperva (Incapsula)", Kind.CDN_WAF, List.of(header("x-iinfo"),
                    headerValue("x-cdn", "incapsula"), headerValue("x-cdn", "imperva"), cookie("incap_ses_"),
                    cookie("visid_incap_"))),
            new Provider("Sucuri", Kind.CDN_WAF, List.of(header("x-sucuri-id"), headerValue("server", "sucuri"))),
            new Provider("Amazon CloudFront", Kind.CDN, List.of(header("x-amz-cf-id"), headerValue("via", "cloudfront"),
                    headerValue("x-cache", "cloudfront"))),
            new Provider("AWS WAF", Kind.WAF, List.of(cookie("aws-waf-token"))),
            new Provider("Fastly", Kind.CDN, List.of(header("x-fastly-request-id"), headerValue("x-served-by", "cache-"))),
            new Provider("Azure Front Door", Kind.CDN, List.of(header("x-azure-ref"))),
            new Provider("Vercel", Kind.CDN, List.of(header("x-vercel-id"), headerValue("server", "vercel"))),
            new Provider("Netlify", Kind.CDN, List.of(header("x-nf-request-id"), headerValue("server", "netlify"))),
            new Provider("Google Cloud", Kind.CDN, List.of(headerValue("via", "1.1 google"))),
            new Provider("F5 BIG-IP ASM", Kind.WAF, List.of(cookie("ts01"))),
            new Provider("Barracuda", Kind.WAF, List.of(cookie("barra_counter_session"))));

    private WafDetector() {
    }

    public static List<ModuleFinding> analyze(HttpHeaders headers) {
        Response response = response(headers);
        List<Map<String, Object>> found = new ArrayList<>();
        boolean waf = false;
        for (Provider provider : PROVIDERS) {
            List<String> signals = provider.signals().stream()
                    .filter(s -> s.matches().test(response))
                    .map(Signal::label)
                    .toList();
            if (!signals.isEmpty()) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("name", provider.name());
                entry.put("type", provider.kind().name());
                entry.put("signals", signals);
                found.add(entry);
                waf |= provider.kind() != Kind.CDN;
            }
        }
        if (found.isEmpty()) {
            return List.of(new ModuleFinding(NOT_DETECTED, Severity.INFO, Map.of(), "waf"));
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("providers", found);
        evidence.put("waf", waf);
        return List.of(new ModuleFinding(DETECTED, Severity.INFO, evidence, "waf"));
    }

    static Response response(HttpHeaders headers) {
        Map<String, List<String>> lower = new LinkedHashMap<>();
        headers.map().forEach((k, v) -> lower.merge(k.toLowerCase(Locale.ROOT), v, (a, b) -> {
            List<String> all = new ArrayList<>(a);
            all.addAll(b);
            return all;
        }));
        Set<String> cookies = new LinkedHashSet<>();
        for (String setCookie : lower.getOrDefault("set-cookie", List.of())) {
            int eq = setCookie.indexOf('=');
            if (eq > 0) {
                cookies.add(setCookie.substring(0, eq).strip().toLowerCase(Locale.ROOT));
            }
        }
        return new Response(lower, cookies);
    }
}
