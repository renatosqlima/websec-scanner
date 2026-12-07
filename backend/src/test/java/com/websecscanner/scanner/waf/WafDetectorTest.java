package com.websecscanner.scanner.waf;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scanner.Fixtures;
import com.websecscanner.scanner.ModuleFinding;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Real response headers saved with {@code curl -s -o /dev/null -D -} (cookie values redacted). */
class WafDetectorTest {

    private static ModuleFinding detect(String fixture) {
        List<ModuleFinding> findings = WafDetector.analyze(Fixtures.load("waf/" + fixture).headers());
        assertThat(findings).hasSize(1);
        return findings.getFirst();
    }

    @SuppressWarnings("unchecked")
    private static List<String> providers(ModuleFinding f) {
        return ((List<Map<String, Object>>) f.evidence().get("providers")).stream()
                .map(p -> (String) p.get("name")).toList();
    }

    @Test
    void cloudflareIsCdnAndWaf() {
        ModuleFinding f = detect("cloudflare.txt");
        assertThat(f.checkId()).isEqualTo(WafDetector.DETECTED);
        assertThat(providers(f)).containsExactly("Cloudflare");
        assertThat(f.evidence()).containsEntry("waf", true);
    }

    @Test
    void cloudfrontAloneIsOnlyACdn() {
        ModuleFinding f = detect("cloudfront.txt");
        assertThat(providers(f)).contains("Amazon CloudFront");
        assertThat(f.evidence()).containsEntry("waf", false);
    }

    @Test
    void otherProviders() {
        assertThat(providers(detect("akamai.txt"))).contains("Akamai");
        assertThat(providers(detect("vercel.txt"))).containsExactly("Vercel");
        assertThat(providers(detect("netlify.txt"))).containsExactly("Netlify");
        assertThat(providers(detect("gov-br.txt"))).contains("F5 BIG-IP ASM");
    }

    @Test
    void signalsAreNamesNeverValues() {
        ModuleFinding f = detect("gov-br.txt");
        assertThat(f.evidence().toString()).doesNotContain("REDACTED");
    }

    @Test
    void nothingDetected() {
        assertThat(detect("github.txt").checkId()).isEqualTo(WafDetector.NOT_DETECTED);
    }
}
