package com.websecscanner.scanner.dns;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * CAA and DNSSEC of the target's host, from DNS only. CAA follows RFC 8659: the closest name up the
 * tree (never the TLD) that has CAA records, following CNAMEs. DNSSEC is checked by the DS record of
 * the host's zone, whose apex is the closest name with its own SOA.
 */
public final class DnsAnalyzer {

    public static final String CAA_MISSING = "dns.caa-missing";
    public static final String DNSSEC_MISSING = "dns.dnssec-missing";

    private DnsAnalyzer() {
    }

    public static List<ModuleFinding> analyze(String host, DnsQuery dns) throws ScannerException {
        List<String> names = tree(host);
        List<ModuleFinding> findings = new ArrayList<>();

        boolean caa = false;
        for (String name : names) {
            if (dns.query(name, "CAA").stream().anyMatch(a -> a.type().equals("CAA"))) {
                caa = true;
                break;
            }
        }
        if (!caa) {
            findings.add(new ModuleFinding(CAA_MISSING, Severity.LOW, Map.of("checked", names), "caa"));
        }

        Optional<String> zone = zoneApex(names, dns);
        if (zone.isPresent() && dns.query(zone.get(), "DS").stream().noneMatch(a -> a.type().equals("DS"))) {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("zone", zone.get());
            findings.add(new ModuleFinding(DNSSEC_MISSING, Severity.INFO, evidence, "dnssec"));
        }
        return findings;
    }

    /** The host and its parents, down to (not including) the TLD: www.a.com.br → www.a.com.br, a.com.br, com.br. */
    static List<String> tree(String host) {
        String[] labels = host.toLowerCase(Locale.ROOT).replaceAll("\\.$", "").split("\\.");
        List<String> names = new ArrayList<>();
        for (int i = 0; i < labels.length - 1; i++) {
            names.add(String.join(".", java.util.Arrays.copyOfRange(labels, i, labels.length)));
        }
        return names;
    }

    private static Optional<String> zoneApex(List<String> names, DnsQuery dns) throws ScannerException {
        for (String name : names) {
            if (dns.query(name, "SOA").stream().anyMatch(a -> a.type().equals("SOA") && a.name().equals(name))) {
                return Optional.of(name);
            }
        }
        return Optional.empty();
    }
}
