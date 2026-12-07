package com.websecscanner.scanner.subdomains;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.dns.DnsQuery;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** Cert Spotter answers and the "not found" pages of hosting services, saved with curl. */
class SubdomainAnalyzerTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-06T12:00:00Z"), ZoneOffset.UTC);
    private static final Instant DEADLINE = CLOCK.instant().plusSeconds(180);

    static String fixture(String name) throws IOException {
        try (InputStream in = SubdomainAnalyzerTest.class.getResourceAsStream("/fixtures/subdomains/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** CNAMEs as a map; names in {@code existing} (or not ending a chain) exist. */
    static final class FakeDns implements DnsQuery {
        final Map<String, String> cnames = new HashMap<>();
        final Set<String> missing = new HashSet<>();

        @Override
        public List<Answer> query(String name, String type) {
            String target = cnames.get(name);
            return target == null || !type.equals("CNAME") ? List.of() : List.of(new Answer(name, "CNAME", target + "."));
        }

        @Override
        public boolean exists(String name) {
            return !missing.contains(name);
        }
    }

    static final class FakeHttp implements SubdomainAnalyzer.HttpProbe {
        final Map<String, String> bodies = new HashMap<>();
        final List<String> probed = new ArrayList<>();

        @Override
        public Optional<String> body(String host) {
            probed.add(host);
            return Optional.ofNullable(bodies.get(host));
        }
    }

    @Test
    void parsesCertSpotter() throws IOException {
        Set<String> names = CertSpotterParser.names(fixture("certspotter-owasp-org.json"), "owasp.org");
        assertThat(names).contains("owasp.org", "aghast.owasp.org", "admin.owasp.org", "secureflag.owasp.org",
                "support.docs.owasp.org");
        // wildcards lose the "*." and names of other domains in the same certificates are dropped
        assertThat(names).allMatch(n -> n.equals("owasp.org") || n.endsWith(".owasp.org"))
                .noneMatch(n -> n.startsWith("*"));
        assertThat(CertSpotterParser.names(fixture("certspotter-securitytxt-org.json"), "securitytxt.org"))
                .contains("securitytxt.org");
    }

    @Test
    void takeoverByServicePage() throws Exception {
        FakeDns dns = new FakeDns();
        dns.cnames.put("aghast.owasp.org", "owasp-aghast.github.io");
        dns.cnames.put("files.owasp.org", "owasp-files.s3.amazonaws.com");
        dns.cnames.put("app.owasp.org", "owasp-app.herokuapp.com");
        dns.cnames.put("admin.owasp.org", "vercel-dns-016.com");
        FakeHttp http = new FakeHttp();
        http.bodies.put("aghast.owasp.org", fixture("github-pages-404.html"));
        http.bodies.put("files.owasp.org", fixture("s3-no-such-bucket.xml"));
        http.bodies.put("app.owasp.org", fixture("heroku-no-such-app.html"));
        Set<String> names = new TreeSet<>(List.of("owasp.org", "www.owasp.org", "aghast.owasp.org",
                "files.owasp.org", "app.owasp.org", "admin.owasp.org"));

        List<ModuleFinding> findings = SubdomainAnalyzer.analyze("owasp.org", names, dns, http, CLOCK, DEADLINE);

        assertThat(findings.getFirst().checkId()).isEqualTo(SubdomainAnalyzer.DISCOVERED);
        assertThat(findings.getFirst().evidence()).containsEntry("count", 5).containsEntry("checked", 5);
        assertThat(findings.subList(1, findings.size())).extracting(ModuleFinding::fingerprintKey)
                .containsExactlyInAnyOrder("aghast.owasp.org", "files.owasp.org", "app.owasp.org");
        assertThat(findings.subList(1, findings.size())).allSatisfy(f -> {
            assertThat(f.checkId()).isEqualTo(SubdomainAnalyzer.TAKEOVER);
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.evidence()).containsEntry("reason", "fingerprint");
        });
        // only names with a CNAME to a known service are fetched; Vercel is not one
        assertThat(http.probed).containsExactlyInAnyOrder("aghast.owasp.org", "files.owasp.org", "app.owasp.org");
    }

    @Test
    void claimedSiteIsFine() throws Exception {
        FakeDns dns = new FakeDns();
        dns.cnames.put("aghast.owasp.org", "owasp-aghast.github.io");
        FakeHttp http = new FakeHttp();
        http.bodies.put("aghast.owasp.org", "<html><title>AGHAST</title></html>");

        assertThat(SubdomainAnalyzer.analyze("owasp.org", Set.of("aghast.owasp.org"), dns, http, CLOCK, DEADLINE))
                .extracting(ModuleFinding::checkId).containsExactly(SubdomainAnalyzer.DISCOVERED);
    }

    @Test
    void nxdomainTargets() throws Exception {
        FakeDns dns = new FakeDns();
        dns.cnames.put("old.example.com", "old-example.azurewebsites.net");
        dns.cnames.put("legacy.example.com", "edge.example-cdn.net");
        dns.cnames.put("edge.example-cdn.net", "gone.example-cdn.net");
        dns.missing.add("old-example.azurewebsites.net");
        dns.missing.add("gone.example-cdn.net");
        FakeHttp http = new FakeHttp();

        List<ModuleFinding> findings = SubdomainAnalyzer.analyze("example.com",
                Set.of("old.example.com", "legacy.example.com"), dns, http, CLOCK, DEADLINE);

        assertThat(findings).filteredOn(f -> f.checkId().equals(SubdomainAnalyzer.TAKEOVER)).singleElement()
                .satisfies(f -> assertThat(f.evidence()).containsEntry("provider", "Microsoft Azure")
                        .containsEntry("reason", "nxdomain"));
        assertThat(findings).filteredOn(f -> f.checkId().equals(SubdomainAnalyzer.DANGLING)).singleElement()
                .satisfies(f -> assertThat(f.evidence())
                        .containsEntry("cname", List.of("edge.example-cdn.net", "gone.example-cdn.net")));
        assertThat(http.probed).isEmpty();
    }

    @Test
    void cnameLoopStops() throws Exception {
        FakeDns dns = new FakeDns();
        dns.cnames.put("a.example.com", "b.example.com");
        dns.cnames.put("b.example.com", "a.example.com");
        assertThat(SubdomainAnalyzer.cnameChain("a.example.com", dns)).containsExactly("b.example.com", "a.example.com");
    }

    @Test
    void nothingButTheDomain() throws Exception {
        assertThat(SubdomainAnalyzer.analyze("example.com", Set.of("example.com"), new FakeDns(), new FakeHttp(),
                CLOCK, DEADLINE)).isEmpty();
    }

    @Test
    void stopsAtTheDeadline() throws Exception {
        FakeDns dns = new FakeDns();
        List<ModuleFinding> findings = SubdomainAnalyzer.analyze("example.com", Set.of("a.example.com"), dns,
                new FakeHttp(), CLOCK, CLOCK.instant().minusSeconds(1));
        assertThat(findings.getFirst().evidence()).containsEntry("checked", 0);
    }
}
