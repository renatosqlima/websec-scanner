package com.websecscanner.scanner.dns;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/** Answers captured with {@code dig +noall +answer <type> <name>} (fixtures/dns/<host>.json). */
class DnsAnalyzerTest {

    static final class FixtureDns implements DnsQuery {
        final Map<String, List<Map<String, String>>> answers;
        final List<String> queried = new ArrayList<>();

        FixtureDns(String host) throws IOException {
            try (InputStream in = getClass().getResourceAsStream("/fixtures/dns/" + host + ".json")) {
                answers = JsonMapper.builder().build().readValue(in, new TypeReference<>() { });
            }
        }

        @Override
        public List<Answer> query(String name, String type) {
            queried.add(name + " " + type);
            List<Map<String, String>> found = answers.get(name + " " + type);
            if (found == null) {
                throw new AssertionError("not captured: " + name + " " + type);
            }
            return found.stream()
                    .map(a -> new Answer(a.get("name").replaceAll("\\.$", ""), a.get("type"), a.get("data"))).toList();
        }
    }

    private static List<String> checks(String host) throws IOException, ScannerException {
        return DnsAnalyzer.analyze(host, new FixtureDns(host)).stream().map(ModuleFinding::checkId).toList();
    }

    @Test
    void caaOnTheParentDomainCounts() throws Exception {
        assertThat(checks("www.google.com")).containsExactly(DnsAnalyzer.DNSSEC_MISSING);
        assertThat(checks("www.cloudflare.com")).isEmpty(); // CAA on cloudflare.com, www is its own signed zone
    }

    @Test
    void caaReachedThroughCname() throws Exception {
        FixtureDns dns = new FixtureDns("www.github.com");
        List<ModuleFinding> findings = DnsAnalyzer.analyze("www.github.com", dns);

        // www.github.com is a CNAME: its SOA answer belongs to github.com, which is the zone
        assertThat(findings).singleElement().satisfies(f -> {
            assertThat(f.checkId()).isEqualTo(DnsAnalyzer.DNSSEC_MISSING);
            assertThat(f.severity()).isEqualTo(Severity.INFO);
            assertThat(f.evidence()).containsEntry("zone", "github.com");
        });
        assertThat(dns.queried).first().isEqualTo("www.github.com CAA");
    }

    @Test
    void signedZoneWithoutCaa() throws Exception {
        assertThat(checks("example.com")).containsExactly(DnsAnalyzer.CAA_MISSING);
        List<ModuleFinding> govBr = DnsAnalyzer.analyze("www.gov.br", new FixtureDns("www.gov.br"));
        assertThat(govBr).singleElement().satisfies(f -> {
            assertThat(f.checkId()).isEqualTo(DnsAnalyzer.CAA_MISSING);
            assertThat(f.severity()).isEqualTo(Severity.LOW);
            assertThat(f.evidence()).containsEntry("checked", List.of("www.gov.br", "gov.br"));
        });
    }

    @Test
    void cnameToCloudfrontWithoutCaaAnywhere() throws Exception {
        // www.uol.com.br's CAA answer is only the CNAME; nothing up to com.br has CAA
        assertThat(checks("www.uol.com.br")).containsExactly(DnsAnalyzer.CAA_MISSING, DnsAnalyzer.DNSSEC_MISSING);
    }

    @Test
    void treeStopsBeforeTheTld() {
        assertThat(DnsAnalyzer.tree("WWW.Loja.com.br.")).containsExactly("www.loja.com.br", "loja.com.br", "com.br");
        assertThat(DnsAnalyzer.tree("exemplo.com")).containsExactly("exemplo.com");
    }
}
