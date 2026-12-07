package com.websecscanner.scanner.dns;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** zonetransfer.me (digi.ninja's public test zone, which allows AXFR on purpose) and a blocked NS. */
class ZoneTransferCheckTest {

    private static final Map<String, List<DnsQuery.Answer>> ANSWERS = Map.of(
            "zonetransfer.me SOA", List.of(new DnsQuery.Answer("zonetransfer.me", "SOA",
                    "nsztm1.digi.ninja. robin.digi.ninja. 2019100801 172800 900 1209600 3600")),
            "zonetransfer.me NS", List.of(new DnsQuery.Answer("zonetransfer.me", "NS", "nsztm2.digi.ninja."),
                    new DnsQuery.Answer("zonetransfer.me", "NS", "nsztm1.digi.ninja."),
                    new DnsQuery.Answer("zonetransfer.me", "NS", "internal.digi.ninja.")),
            "nsztm1.digi.ninja A", List.of(new DnsQuery.Answer("nsztm1.digi.ninja", "A", "81.4.108.41")),
            "nsztm2.digi.ninja A", List.of(new DnsQuery.Answer("nsztm2.digi.ninja", "A", "5.196.105.10")),
            "internal.digi.ninja A", List.of(new DnsQuery.Answer("internal.digi.ninja", "A", "10.0.0.53")));

    private static final DnsQuery DNS = (name, type) -> ANSWERS.getOrDefault(name + " " + type, List.of());

    @Test
    void reportsEachServerThatHandsOverTheZone() throws Exception {
        List<String> asked = new ArrayList<>();
        AxfrClient axfr = (zone, ns) -> {
            asked.add(ns.getHostAddress());
            return ns.getHostAddress().equals("81.4.108.41")
                    ? Optional.of(new AxfrClient.Transfer(50, List.of("zonetransfer.me", "www.zonetransfer.me"), false))
                    : Optional.empty();
        };

        assertThat(ZoneTransferCheck.run("www.zonetransfer.me", DNS, axfr)).singleElement().satisfies(f -> {
            assertThat(f.checkId()).isEqualTo(ZoneTransferCheck.ZONE_TRANSFER);
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.fingerprintKey()).isEqualTo("nsztm1.digi.ninja");
            assertThat(f.evidence()).containsEntry("zone", "zonetransfer.me").containsEntry("records", 50);
        });
        // a nameserver on a private address is never contacted
        assertThat(asked).containsExactlyInAnyOrder("81.4.108.41", "5.196.105.10");
    }

    @Test
    void blockedAddressesAreSkipped() throws Exception {
        assertThat(ZoneTransferCheck.address("internal.digi.ninja", DNS)).isEmpty();
        assertThat(ZoneTransferCheck.address("nsztm1.digi.ninja", DNS)).map(InetAddress::getHostAddress)
                .contains("81.4.108.41");
    }

    @Test
    void noZoneNoQuery() throws Exception {
        AxfrClient axfr = (zone, ns) -> {
            throw new AssertionError("no transfer without a zone");
        };
        assertThat(ZoneTransferCheck.run("nothing.invalid", (n, t) -> List.of(), axfr)).isEmpty();
    }
}
