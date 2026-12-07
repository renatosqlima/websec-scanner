package com.websecscanner.scanner.dns;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.security.BlockedAddresses;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Tries a zone transfer (AXFR) on each authoritative nameserver of the host's zone. Nameserver
 * addresses come from DNS and pass the same blocked ranges as scan targets, so a zone whose NS
 * points to an internal address never makes the worker connect there.
 */
public final class ZoneTransferCheck {

    public static final String ZONE_TRANSFER = "dns.zone-transfer";
    static final int MAX_NAMESERVERS = 4;

    private ZoneTransferCheck() {
    }

    public static List<ModuleFinding> run(String host, DnsQuery dns, AxfrClient axfr)
            throws ScannerException, InterruptedException {
        Optional<String> zone = DnsAnalyzer.zoneApex(DnsAnalyzer.tree(host), dns);
        if (zone.isEmpty()) {
            return List.of();
        }
        List<String> nameservers = dns.query(zone.get(), "NS").stream()
                .filter(a -> a.type().equals("NS"))
                .map(a -> a.data().toLowerCase(Locale.ROOT).replaceAll("\\.$", ""))
                .distinct()
                .sorted()
                .limit(MAX_NAMESERVERS)
                .toList();
        List<ModuleFinding> findings = new ArrayList<>();
        for (String ns : nameservers) {
            Optional<InetAddress> address = address(ns, dns);
            if (address.isEmpty()) {
                continue;
            }
            Optional<AxfrClient.Transfer> transfer = axfr.transfer(zone.get(), address.get());
            if (transfer.isPresent()) {
                Map<String, Object> evidence = new LinkedHashMap<>();
                evidence.put("zone", zone.get());
                evidence.put("name", ns);
                evidence.put("records", transfer.get().records());
                evidence.put("truncated", transfer.get().truncated());
                evidence.put("sampleNames", transfer.get().names());
                findings.add(new ModuleFinding(ZONE_TRANSFER, Severity.HIGH, evidence, ns));
            }
        }
        return findings;
    }

    /** The nameserver's first public address (IPv4 first); empty if it has none. */
    static Optional<InetAddress> address(String ns, DnsQuery dns) throws ScannerException {
        List<DnsQuery.Answer> answers = new ArrayList<>(dns.query(ns, "A"));
        answers.addAll(dns.query(ns, "AAAA"));
        for (DnsQuery.Answer answer : answers) {
            if (!answer.type().equals("A") && !answer.type().equals("AAAA")) {
                continue;
            }
            InetAddress ip;
            try {
                ip = InetAddress.ofLiteral(answer.data());
            } catch (IllegalArgumentException e) {
                continue;
            }
            if (!BlockedAddresses.isBlocked(ip)) {
                return Optional.of(ip);
            }
        }
        return Optional.empty();
    }
}
