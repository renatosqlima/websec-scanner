package com.websecscanner.scanner.securitytxt;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads {@code /.well-known/security.txt} (RFC 9116): it must be text/plain, have at least one
 * Contact and one Expires in RFC 3339 format, and not be expired. Single-page apps answer 200 with
 * their HTML for any path, so an HTML body counts as no file.
 */
public final class SecurityTxtAnalyzer {

    public static final String MISSING = "security-txt.missing";
    public static final String INCOMPLETE = "security-txt.incomplete";
    public static final String EXPIRED = "security-txt.expired";
    static final int MAX_VALUE_CHARS = 100;

    private SecurityTxtAnalyzer() {
    }

    public static List<ModuleFinding> analyze(String url, int status, String contentType, String body, Instant now) {
        if (status != 200 || !isPlainText(contentType) || looksLikeHtml(body)) {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("url", url);
            evidence.put("status", status);
            return List.of(new ModuleFinding(MISSING, Severity.INFO, evidence, "missing"));
        }
        List<String> contacts = new ArrayList<>();
        List<String> expires = new ArrayList<>();
        for (String raw : body.lines().toList()) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("-----")) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String field = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).strip();
            if (field.equals("contact") && !value.isEmpty()) {
                contacts.add(value);
            } else if (field.equals("expires")) {
                expires.add(value);
            }
        }

        List<ModuleFinding> findings = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        List<String> invalid = new ArrayList<>();
        if (contacts.isEmpty()) {
            missing.add("Contact");
        }
        OffsetDateTime expiry = null;
        if (expires.isEmpty()) {
            missing.add("Expires");
        } else {
            try {
                // RFC 3339 allows a lowercase "z", which java.time does not.
                expiry = OffsetDateTime.parse(expires.getFirst().replaceAll("z$", "Z"));
            } catch (DateTimeParseException e) {
                invalid.add("Expires");
            }
        }
        if (!missing.isEmpty() || !invalid.isEmpty()) {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("url", url);
            evidence.put("missingFields", missing);
            evidence.put("invalidFields", invalid);
            if (!invalid.isEmpty()) {
                evidence.put("expires", cut(expires.getFirst()));
            }
            findings.add(new ModuleFinding(INCOMPLETE, Severity.LOW, evidence, "incomplete"));
        }
        if (expiry != null && expiry.toInstant().isBefore(now)) {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("url", url);
            evidence.put("expires", cut(expires.getFirst()));
            findings.add(new ModuleFinding(EXPIRED, Severity.LOW, evidence, "expired"));
        }
        return findings;
    }

    static boolean isPlainText(String contentType) {
        return contentType != null && contentType.toLowerCase(Locale.ROOT).strip().startsWith("text/plain");
    }

    static boolean looksLikeHtml(String body) {
        String start = body.stripLeading().toLowerCase(Locale.ROOT);
        return start.startsWith("<!doctype") || start.startsWith("<html") || start.startsWith("<!--")
                || start.contains("<html");
    }

    private static String cut(String value) {
        return value.length() <= MAX_VALUE_CHARS ? value : value.substring(0, MAX_VALUE_CHARS);
    }
}
