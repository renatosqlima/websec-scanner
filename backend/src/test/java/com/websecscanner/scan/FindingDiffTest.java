package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.finding.Finding;
import com.websecscanner.finding.Severity;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class FindingDiffTest {

    private static final UUID SCAN = UUID.randomUUID();

    private static Finding finding(String module, String fingerprint) {
        return new Finding(SCAN, module, module + ".check", Severity.MEDIUM, "A02:2025", Map.of(), fingerprint);
    }

    @Test
    void classifiesNewPersistentAndFixedByFingerprint() {
        Finding stays = finding("headers", "hsts");
        Finding appears = finding("cookies", "session");
        Finding stillThere = finding("headers", "hsts");
        Finding gone = finding("headers", "csp");

        FindingDiff.Result diff = FindingDiff.of(List.of(stays, appears), Map.of(), List.of(stillThere, gone), Map.of());

        assertThat(diff.changes()).containsExactlyInAnyOrderEntriesOf(Map.of(
                stays.getId(), FindingChange.PERSISTENT,
                appears.getId(), FindingChange.NEW));
        assertThat(diff.fixed()).containsExactly(gone);
        assertThat(diff.skippedModules()).isEmpty();
    }

    @Test
    void moduleThatFailedNowDoesNotCountAsFixed() {
        Finding oldTls = finding("tls", "tls10");

        FindingDiff.Result diff = FindingDiff.of(List.of(), Map.of("tls", "tempo limite"), List.of(oldTls), Map.of());

        assertThat(diff.fixed()).isEmpty();
        assertThat(diff.skippedModules()).containsExactly("tls");
    }

    @Test
    void moduleThatFailedBeforeDoesNotCountAsNew() {
        Finding tls = finding("tls", "tls10");
        Finding header = finding("headers", "hsts");

        FindingDiff.Result diff = FindingDiff.of(List.of(tls, header), Map.of(), List.of(), Map.of("tls", "erro"));

        assertThat(diff.changes()).containsExactlyEntriesOf(Map.of(header.getId(), FindingChange.NEW));
        assertThat(diff.skippedModules()).containsExactly("tls");
    }
}
