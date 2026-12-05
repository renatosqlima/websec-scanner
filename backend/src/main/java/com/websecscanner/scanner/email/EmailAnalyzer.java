package com.websecscanner.scanner.email;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** SPF, DMARC and DKIM of a domain, from its TXT records. Pure logic over a {@link TxtLookup}. */
public final class EmailAnalyzer {

    public static final String SPF_MISSING = "email.spf-missing";
    public static final String SPF_MULTIPLE = "email.spf-multiple";
    public static final String SPF_PASS_ALL = "email.spf-pass-all";
    public static final String SPF_NEUTRAL = "email.spf-neutral";
    public static final String SPF_TOO_MANY_LOOKUPS = "email.spf-too-many-lookups";
    public static final String DMARC_MISSING = "email.dmarc-missing";
    public static final String DMARC_INVALID = "email.dmarc-invalid";
    public static final String DMARC_NOT_ENFORCED = "email.dmarc-not-enforced";
    public static final String DKIM_NOT_FOUND = "email.dkim-not-found";

    public static final Set<String> CHECK_IDS = Set.of(SPF_MISSING, SPF_MULTIPLE, SPF_PASS_ALL, SPF_NEUTRAL,
            SPF_TOO_MANY_LOOKUPS, DMARC_MISSING, DMARC_INVALID, DMARC_NOT_ENFORCED, DKIM_NOT_FOUND);

    /** Common DKIM selectors (Google Workspace, Microsoft 365, Mailchimp, SendGrid, generic). */
    public static final List<String> DKIM_SELECTORS =
            List.of("google", "selector1", "selector2", "default", "k1", "s1", "s2", "mail", "dkim", "smtp");

    /** RFC 7208 4.6.4: at most 10 terms that cause DNS lookups. */
    static final int MAX_SPF_LOOKUPS = 10;
    private static final Pattern ALL = Pattern.compile("^([+\\-~?]?)all$");
    private static final Pattern LOOKUP_TERM =
            Pattern.compile("^[+\\-~?]?(include:|a\\b|a:|a/|mx\\b|mx:|mx/|ptr\\b|ptr:|exists:)|^redirect=");
    private static final Pattern TARGET = Pattern.compile("^[+\\-~?]?(?:include:|redirect=)(.+)$");

    private EmailAnalyzer() {
    }

    public static List<ModuleFinding> analyze(String domain, TxtLookup dns) throws ScannerException {
        List<ModuleFinding> findings = new ArrayList<>();
        List<String> spf = spfRecords(dns.txt(domain));
        boolean nullSpf = checkSpf(domain, spf, dns, findings);
        checkDmarc(domain, dns, findings);
        if (!nullSpf && !hasDkim(domain, dns)) {
            findings.add(ModuleFinding.of(DKIM_NOT_FOUND, Severity.INFO, Map.of("selectorsChecked", DKIM_SELECTORS)));
        }
        return findings;
    }

    /** Returns true when the domain declares it sends no email ("v=spf1 -all"). */
    private static boolean checkSpf(String domain, List<String> spf, TxtLookup dns, List<ModuleFinding> findings)
            throws ScannerException {
        if (spf.isEmpty()) {
            findings.add(ModuleFinding.of(SPF_MISSING, Severity.MEDIUM, Map.of("domain", domain)));
            return false;
        }
        if (spf.size() > 1) {
            findings.add(ModuleFinding.of(SPF_MULTIPLE, Severity.MEDIUM, Map.of("records", spf)));
            return false;
        }
        String record = spf.getFirst();
        List<String> terms = terms(record);
        String allQualifier = null;
        boolean redirect = false;
        for (String term : terms) {
            Matcher m = ALL.matcher(term);
            if (m.matches()) {
                allQualifier = m.group(1).isEmpty() ? "+" : m.group(1);
            }
            redirect |= term.startsWith("redirect=");
        }
        if ("+".equals(allQualifier)) {
            findings.add(ModuleFinding.of(SPF_PASS_ALL, Severity.HIGH, Map.of("record", record)));
        } else if ("?".equals(allQualifier) || (allQualifier == null && !redirect)) {
            findings.add(ModuleFinding.of(SPF_NEUTRAL, Severity.LOW, Map.of("record", record)));
        }
        int lookups = countLookups(record, dns, new HashSet<>(Set.of(domain)));
        if (lookups > MAX_SPF_LOOKUPS) {
            findings.add(ModuleFinding.of(SPF_TOO_MANY_LOOKUPS, Severity.MEDIUM,
                    Map.of("lookups", lookups, "limit", MAX_SPF_LOOKUPS)));
        }
        return terms.size() == 1 && "-".equals(allQualifier);
    }

    /**
     * Counts SPF terms that need DNS, following include/redirect. Stops as soon as the limit is
     * exceeded, so a hostile record cannot make us run unbounded queries.
     */
    static int countLookups(String record, TxtLookup dns, Set<String> visited) throws ScannerException {
        int count = 0;
        for (String term : terms(record)) {
            if (!LOOKUP_TERM.matcher(term).find()) {
                continue;
            }
            count++;
            if (count > MAX_SPF_LOOKUPS) {
                return count;
            }
            Matcher target = TARGET.matcher(term);
            if (target.matches()) {
                String name = target.group(1).toLowerCase(Locale.ROOT);
                if (name.contains("%") || !visited.add(name)) {
                    continue; // macros are expanded per message; loops are counted once
                }
                List<String> nested = spfRecords(dns.txt(name));
                if (!nested.isEmpty()) {
                    count += countLookups(nested.getFirst(), dns, visited);
                    if (count > MAX_SPF_LOOKUPS) {
                        return count;
                    }
                }
            }
        }
        return count;
    }

    private static void checkDmarc(String domain, TxtLookup dns, List<ModuleFinding> findings) throws ScannerException {
        // Subdomains inherit the policy of the organizational domain: walk up until a record is found.
        String name = domain;
        List<String> records = List.of();
        String foundAt = null;
        while (name.contains(".")) {
            records = dns.txt("_dmarc." + name).stream()
                    .filter(r -> r.trim().toLowerCase(Locale.ROOT).startsWith("v=dmarc1"))
                    .toList();
            if (!records.isEmpty()) {
                foundAt = name;
                break;
            }
            name = name.substring(name.indexOf('.') + 1);
            if (!name.contains(".")) {
                break; // never query _dmarc.<tld>
            }
        }
        if (records.isEmpty()) {
            findings.add(ModuleFinding.of(DMARC_MISSING, Severity.MEDIUM, Map.of("domain", domain)));
            return;
        }
        if (records.size() > 1) {
            findings.add(ModuleFinding.of(DMARC_INVALID, Severity.MEDIUM, Map.of("records", records)));
            return;
        }
        Map<String, String> tags = dmarcTags(records.getFirst());
        String policy = tags.getOrDefault("p", "");
        if (!Set.of("none", "quarantine", "reject").contains(policy)) {
            findings.add(ModuleFinding.of(DMARC_INVALID, Severity.MEDIUM, Map.of("record", records.getFirst())));
        } else if (policy.equals("none")) {
            findings.add(ModuleFinding.of(DMARC_NOT_ENFORCED, Severity.LOW,
                    Map.of("record", records.getFirst(), "domain", foundAt)));
        }
    }

    static Map<String, String> dmarcTags(String record) {
        Map<String, String> tags = new LinkedHashMap<>();
        for (String part : record.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                tags.putIfAbsent(part.substring(0, eq).trim().toLowerCase(Locale.ROOT),
                        part.substring(eq + 1).trim().toLowerCase(Locale.ROOT));
            }
        }
        return tags;
    }

    private static boolean hasDkim(String domain, TxtLookup dns) throws ScannerException {
        for (String selector : DKIM_SELECTORS) {
            for (String record : dns.txt(selector + "._domainkey." + domain)) {
                // An empty p= means a revoked key (some domains answer every selector like that).
                String p = dmarcTags(record).get("p");
                if (p != null && !p.isEmpty()) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<String> spfRecords(List<String> txt) {
        return txt.stream()
                .map(String::trim)
                .filter(r -> r.toLowerCase(Locale.ROOT).equals("v=spf1") || r.toLowerCase(Locale.ROOT).startsWith("v=spf1 "))
                .toList();
    }

    private static List<String> terms(String record) {
        String[] parts = record.trim().toLowerCase(Locale.ROOT).split("\\s+");
        List<String> terms = new ArrayList<>();
        for (int i = 1; i < parts.length; i++) { // skip "v=spf1"
            terms.add(parts[i]);
        }
        return terms;
    }
}
