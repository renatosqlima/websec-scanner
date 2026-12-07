package com.websecscanner.scanner.subdomains;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.dns.DnsQuery;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Looks for subdomain takeover among the names found in Certificate Transparency logs. Only names
 * that are a CNAME are checked: when the CNAME's final target does not exist (NXDOMAIN) the name is
 * dangling, and when it points to a hosting service that shows its "not found" page, the name can be
 * claimed there. Nothing is ever registered or claimed.
 */
public final class SubdomainAnalyzer {

    public static final String DISCOVERED = "subdomains.discovered";
    public static final String TAKEOVER = "subdomains.takeover";
    public static final String DANGLING = "subdomains.dangling-cname";
    static final int MAX_CHECKED = 100;
    static final int MAX_PROBES = 20;
    static final int MAX_SAMPLE = 30;
    static final int MAX_CNAME_HOPS = 8;

    /** The body of {@code https://<host>/} (or http), or empty when it cannot be fetched. */
    @FunctionalInterface
    public interface HttpProbe {
        Optional<String> body(String host) throws InterruptedException;
    }

    private SubdomainAnalyzer() {
    }

    public static List<ModuleFinding> analyze(String domain, Set<String> names, DnsQuery dns, HttpProbe http,
            Clock clock, Instant deadline) throws ScannerException, InterruptedException {
        List<String> subdomains = names.stream().filter(n -> !n.equals(domain)).sorted().toList();
        if (subdomains.isEmpty()) {
            return List.of();
        }
        List<ModuleFinding> findings = new ArrayList<>();
        int checked = 0;
        int probes = 0;
        for (String sub : subdomains) {
            if (checked >= MAX_CHECKED || clock.instant().isAfter(deadline)) {
                break;
            }
            checked++;
            List<String> chain = cnameChain(sub, dns);
            if (chain.isEmpty()) {
                continue;
            }
            String target = chain.getLast();
            Optional<TakeoverProviders.Provider> provider = chain.stream()
                    .map(TakeoverProviders::forCname).flatMap(Optional::stream).findFirst();
            if (!dns.exists(target)) {
                findings.add(provider.isPresent()
                        ? finding(TAKEOVER, Severity.HIGH, sub, chain, provider.get().name(), "nxdomain")
                        : finding(DANGLING, Severity.MEDIUM, sub, chain, null, "nxdomain"));
            } else if (provider.isPresent() && provider.get().fingerprint() != null && probes < MAX_PROBES) {
                probes++;
                Optional<String> body = http.body(sub);
                if (body.isPresent() && body.get().contains(provider.get().fingerprint())) {
                    findings.add(finding(TAKEOVER, Severity.HIGH, sub, chain, provider.get().name(), "fingerprint"));
                }
            }
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("domain", domain);
        evidence.put("count", subdomains.size());
        evidence.put("checked", checked);
        evidence.put("subdomains", subdomains.subList(0, Math.min(MAX_SAMPLE, subdomains.size())));
        findings.addFirst(new ModuleFinding(DISCOVERED, Severity.INFO, evidence, "discovered"));
        return findings;
    }

    /** The CNAME targets from {@code name}, in order; empty when it is not a CNAME. */
    static List<String> cnameChain(String name, DnsQuery dns) throws ScannerException {
        List<String> chain = new ArrayList<>();
        String current = name;
        for (int hop = 0; hop < MAX_CNAME_HOPS; hop++) {
            String from = current;
            Optional<String> next = dns.query(current, "CNAME").stream()
                    .filter(a -> a.type().equals("CNAME") && a.name().equalsIgnoreCase(from))
                    .map(a -> a.data().toLowerCase(Locale.ROOT).replaceAll("\\.$", ""))
                    .findFirst();
            if (next.isEmpty() || chain.contains(next.get())) {
                break;
            }
            chain.add(next.get());
            current = next.get();
        }
        return chain;
    }

    private static ModuleFinding finding(String checkId, Severity severity, String sub, List<String> chain,
            String provider, String reason) {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("name", sub);
        evidence.put("cname", chain);
        if (provider != null) {
            evidence.put("provider", provider);
        }
        evidence.put("reason", reason);
        return new ModuleFinding(checkId, severity, evidence, sub);
    }
}
