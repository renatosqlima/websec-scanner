package com.websecscanner.scanner.nuclei;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.security.ValidatedTarget;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class NucleiModuleTest {

    private final NucleiModule module = new NucleiModule(null, "nuclei", "/opt/nuclei-templates", 30, 10);

    private static ScanContext ctx(String url, String ip) throws Exception {
        URI uri = URI.create(url);
        return new ScanContext(UUID.randomUUID(), ScanType.ACTIVE,
                new ValidatedTarget(uri, uri.getHost(), 443, List.of(InetAddress.getByName(ip))), null);
    }

    private static String valueAfter(List<String> cmd, String flag) {
        return cmd.get(cmd.indexOf(flag) + 1);
    }

    @Test
    void conservativeCommand() throws Exception {
        List<String> cmd = module.command(ctx("https://exemplo.com/", "93.184.215.14"), Path.of("/w/out.jsonl"));

        assertThat(cmd.getFirst()).isEqualTo("nuclei");
        assertThat(valueAfter(cmd, "-target")).isEqualTo("https://exemplo.com/");
        assertThat(valueAfter(cmd, "-templates")).isEqualTo("/opt/nuclei-templates/http");
        assertThat(valueAfter(cmd, "-type")).isEqualTo("http");
        assertThat(valueAfter(cmd, "-exclude-tags").split(","))
                .contains("dos", "intrusive", "fuzz", "dast", "bruteforce", "brute-force", "default-login");
        assertThat(valueAfter(cmd, "-rate-limit")).isEqualTo("30");
        assertThat(valueAfter(cmd, "-max-time")).isEqualTo("10m");
        assertThat(cmd).contains("-no-interactsh", "-disable-update-check", "-omit-raw", "-follow-host-redirects",
                "-restrict-local-network-access");
        // No shell anywhere: one argument per element.
        assertThat(cmd).noneMatch(arg -> arg.contains(" "));
    }

    @Test
    void localNetworkRestrictionIsLiftedOnlyForTargetsOnPrivateAddresses() throws Exception {
        // Only reachable through the test allowlist (e.g. Juice Shop in Docker).
        assertThat(module.command(ctx("http://juice-shop.test/", "172.18.0.5"), Path.of("/w/o")))
                .doesNotContain("-restrict-local-network-access");
    }

    @Test
    void activeOnly() {
        assertThat(module.supportedTypes()).containsExactly(ScanType.ACTIVE);
    }
}
