package com.websecscanner.scanner.cookies;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure analysis of the Set-Cookie headers of a response. Cookie values are never kept: the evidence
 * has only the cookie name and the attributes present.
 */
public final class CookiesAnalyzer {

    public static final String SECURE_MISSING = "cookies.secure-missing";
    public static final String HTTPONLY_MISSING = "cookies.httponly-missing";
    public static final String SAMESITE_MISSING = "cookies.samesite-missing";

    public static final Set<String> CHECK_IDS = Set.of(SECURE_MISSING, HTTPONLY_MISSING, SAMESITE_MISSING);

    record ParsedCookie(String name, Map<String, String> attributes) {

        boolean has(String attribute) {
            return attributes.containsKey(attribute);
        }

        /** Set-Cookie that only deletes the cookie (Max-Age <= 0 or an expiry in 1970). */
        boolean isDeletion() {
            String maxAge = attributes.get("max-age");
            if (maxAge != null && maxAge.trim().matches("-?\\d+") && Long.parseLong(maxAge.trim()) <= 0) {
                return true;
            }
            String expires = attributes.get("expires");
            return expires != null && expires.contains("1970");
        }
    }

    private CookiesAnalyzer() {
    }

    public static List<ModuleFinding> analyze(URI url, HttpHeaders headers) {
        boolean https = "https".equalsIgnoreCase(url.getScheme());
        Map<String, ParsedCookie> cookies = new LinkedHashMap<>();
        for (String header : headers.allValues("set-cookie")) {
            ParsedCookie cookie = parse(header);
            if (cookie != null && !cookie.isDeletion()) {
                cookies.putIfAbsent(cookie.name(), cookie);
            }
        }
        List<ModuleFinding> findings = new ArrayList<>();
        for (ParsedCookie cookie : cookies.values()) {
            Map<String, Object> evidence = Map.of(
                    "cookie", cookie.name(),
                    "attributes", List.copyOf(cookie.attributes().keySet()));
            // Without HTTPS the Secure flag cannot work; headers.no-https already covers that case.
            if (https && !cookie.has("secure")) {
                findings.add(new ModuleFinding(SECURE_MISSING, Severity.MEDIUM, evidence, cookie.name()));
            }
            if (!cookie.has("httponly")) {
                findings.add(new ModuleFinding(HTTPONLY_MISSING, Severity.LOW, evidence, cookie.name()));
            }
            if (!cookie.has("samesite")) {
                findings.add(new ModuleFinding(SAMESITE_MISSING, Severity.LOW, evidence, cookie.name()));
            }
        }
        return findings;
    }

    static ParsedCookie parse(String header) {
        String[] parts = header.split(";");
        int eq = parts[0].indexOf('=');
        if (eq <= 0) {
            return null;
        }
        String name = parts[0].substring(0, eq).trim();
        if (name.isEmpty()) {
            return null;
        }
        Map<String, String> attributes = new LinkedHashMap<>();
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i].trim();
            if (part.isEmpty()) {
                continue;
            }
            int sep = part.indexOf('=');
            String key = (sep < 0 ? part : part.substring(0, sep)).trim().toLowerCase(Locale.ROOT);
            String value = sep < 0 ? "" : part.substring(sep + 1).trim();
            attributes.putIfAbsent(key, value);
        }
        return new ParsedCookie(name, attributes);
    }
}
