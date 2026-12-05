package com.websecscanner.scanner.email;

import static com.websecscanner.scanner.email.EmailAnalyzer.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScannerException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class EmailAnalyzerTest {

    private static List<String> checkIds(String domain, TxtLookup dns) throws ScannerException {
        return EmailAnalyzer.analyze(domain, dns).stream().map(ModuleFinding::checkId).toList();
    }

    private static FixtureDns dns(Map<String, List<String>> records) {
        return new FixtureDns(records);
    }

    private static Map<String, List<String>> base(String spf) {
        Map<String, List<String>> m = new HashMap<>();
        m.put("exemplo.com", List.of(spf));
        m.put("_dmarc.exemplo.com", List.of("v=DMARC1; p=reject"));
        m.put("google._domainkey.exemplo.com", List.of("v=DKIM1; k=rsa; p=MIIBIjAN"));
        return m;
    }

    // --- real records ---

    @Test
    void nullSpfDomainWithRejectHasNoFindingsAndSkipsDkim() throws Exception {
        // example.com: "v=spf1 -all", p=reject, every selector answers with a revoked key.
        assertThat(checkIds("example.com", FixtureDns.load("example.com"))).isEmpty();
    }

    @Test
    void githubIsClean() throws Exception {
        assertThat(checkIds("github.com", FixtureDns.load("github.com"))).isEmpty();
    }

    @Test
    void googleUsesSelectorsOutsideTheCommonList() throws Exception {
        assertThat(EmailAnalyzer.analyze("google.com", FixtureDns.load("google.com")))
                .extracting(ModuleFinding::checkId, ModuleFinding::severity)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(DKIM_NOT_FOUND, Severity.INFO));
    }

    @Test
    void dmarcMonitoringOnly() throws Exception {
        assertThat(checkIds("uol.com.br", FixtureDns.load("uol.com.br"))).containsExactly(DMARC_NOT_ENFORCED);
        assertThat(checkIds("php.net", FixtureDns.load("php.net"))).containsExactly(DMARC_NOT_ENFORCED);
    }

    @Test
    void domainWithoutAnyEmailRecords() throws Exception {
        assertThat(checkIds("neverssl.com", FixtureDns.load("neverssl.com")))
                .containsExactly(SPF_MISSING, DMARC_MISSING, DKIM_NOT_FOUND);
    }

    // --- SPF ---

    @Test
    void passAllIsHigh() throws Exception {
        var findings = EmailAnalyzer.analyze("exemplo.com", dns(base("v=spf1 include:_spf.google.com +all")));
        assertThat(findings).extracting(ModuleFinding::checkId).containsExactly(SPF_PASS_ALL);
        assertThat(findings.getFirst().severity()).isEqualTo(Severity.HIGH);
        assertThat(checkIds("exemplo.com", dns(base("v=spf1 a mx all")))).containsExactly(SPF_PASS_ALL);
    }

    @Test
    void neutralOrMissingAll() throws Exception {
        assertThat(checkIds("exemplo.com", dns(base("v=spf1 mx ?all")))).containsExactly(SPF_NEUTRAL);
        assertThat(checkIds("exemplo.com", dns(base("v=spf1 mx")))).containsExactly(SPF_NEUTRAL);
    }

    @Test
    void softFailAndRedirectAreAccepted() throws Exception {
        assertThat(checkIds("exemplo.com", dns(base("v=spf1 mx ~all")))).isEmpty();
        var m = base("v=spf1 redirect=_spf.exemplo.com");
        m.put("_spf.exemplo.com", List.of("v=spf1 ip4:192.0.2.0/24 -all"));
        assertThat(checkIds("exemplo.com", dns(m))).isEmpty();
    }

    @Test
    void multipleSpfRecords() throws Exception {
        var m = base("v=spf1 mx -all");
        m.put("exemplo.com", List.of("v=spf1 mx -all", "v=spf1 include:x.net -all", "google-site-verification=abc"));
        assertThat(checkIds("exemplo.com", dns(m))).containsExactly(SPF_MULTIPLE);
    }

    @Test
    void ignoresOtherTxtRecordsAndSimilarPrefixes() throws Exception {
        var m = base("v=spf1 mx -all");
        m.put("exemplo.com", List.of("v=spf10 nope", "MS=ms123", "v=spf1 mx -all"));
        assertThat(checkIds("exemplo.com", dns(m))).isEmpty();
    }

    @Test
    void tooManyLookupsFollowsIncludes() throws Exception {
        var m = base("v=spf1 include:a.net include:b.net -all");
        m.put("a.net", List.of("v=spf1 a mx include:c.net ~all"));
        m.put("b.net", List.of("v=spf1 mx a:x.b.net exists:%{i}.b.net ptr ~all"));
        m.put("c.net", List.of("v=spf1 include:a.net mx ip4:192.0.2.1 ~all")); // loop back to a.net
        // exemplo: 2, a: 3, c: 2 (a.net counted, not followed again), b: 4 → 11
        assertThat(EmailAnalyzer.countLookups("v=spf1 include:a.net include:b.net -all", dns(m), new java.util.HashSet<>())).isEqualTo(11);
        var findings = EmailAnalyzer.analyze("exemplo.com", dns(m));
        assertThat(findings).extracting(ModuleFinding::checkId).containsExactly(SPF_TOO_MANY_LOOKUPS);
        assertThat(findings.getFirst().evidence()).containsEntry("limit", 10);
    }

    @Test
    void lookupCountingStopsAtTheLimit() throws Exception {
        var m = base("v=spf1 include:loop.net -all");
        m.put("loop.net", List.of("v=spf1 a a a a a a a a a a a a a a a a a a a a a include:loop2.net -all"));
        FixtureDns dns = dns(m);
        EmailAnalyzer.analyze("exemplo.com", dns);
        assertThat(dns.queried).doesNotContain("loop2.net");
    }

    @Test
    void tenLookupsIsStillOk() throws Exception {
        assertThat(checkIds("exemplo.com", dns(base("v=spf1 a a a a a mx mx mx mx mx -all")))).isEmpty();
    }

    // --- DMARC ---

    @Test
    void dmarcIsInheritedFromTheParentDomain() throws Exception {
        var m = base("v=spf1 mx -all");
        m.put("loja.exemplo.com", List.of("v=spf1 mx -all"));
        m.put("google._domainkey.loja.exemplo.com", List.of("v=DKIM1; p=MIIB"));
        FixtureDns dns = dns(m);
        assertThat(checkIds("loja.exemplo.com", dns)).isEmpty();
        assertThat(dns.queried).contains("_dmarc.loja.exemplo.com", "_dmarc.exemplo.com").doesNotContain("_dmarc.com");
    }

    @Test
    void dmarcWithoutValidPolicyOrDuplicated() throws Exception {
        var m = base("v=spf1 mx -all");
        m.put("_dmarc.exemplo.com", List.of("v=DMARC1; rua=mailto:d@exemplo.com"));
        assertThat(checkIds("exemplo.com", dns(m))).containsExactly(DMARC_INVALID);
        m.put("_dmarc.exemplo.com", List.of("v=DMARC1; p=reject", "v=DMARC1; p=none"));
        assertThat(checkIds("exemplo.com", dns(m))).containsExactly(DMARC_INVALID);
    }

    @Test
    void dmarcPolicyIsCaseInsensitive() throws Exception {
        var m = base("v=spf1 mx -all");
        m.put("_dmarc.exemplo.com", List.of("v=DMARC1;p=Quarantine;pct=100"));
        assertThat(checkIds("exemplo.com", dns(m))).isEmpty();
    }

    // --- DKIM ---

    @Test
    void revokedKeysDoNotCountAsDkim() throws Exception {
        var m = base("v=spf1 mx -all");
        m.put("google._domainkey.exemplo.com", List.of("v=DKIM1; p="));
        assertThat(checkIds("exemplo.com", dns(m))).containsExactly(DKIM_NOT_FOUND);
    }

    @Test
    void dnsFailuresBecomeModuleErrors() {
        TxtLookup failing = name -> {
            throw new ScannerException("SERVFAIL");
        };
        assertThatThrownBy(() -> EmailAnalyzer.analyze("exemplo.com", failing)).isInstanceOf(ScannerException.class);
    }

    @Test
    void emailDomainDropsWww() {
        assertThat(EmailModule.emailDomain("www.exemplo.com.br")).isEqualTo("exemplo.com.br");
        assertThat(EmailModule.emailDomain("loja.exemplo.com")).isEqualTo("loja.exemplo.com");
        assertThat(EmailModule.emailDomain("www.com")).isEqualTo("www.com");
    }
}
