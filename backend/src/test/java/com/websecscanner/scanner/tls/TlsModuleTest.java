package com.websecscanner.scanner.tls;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.security.ProcessRunner;
import com.websecscanner.security.ValidatedTarget;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Command building only; the tool itself never runs in unit tests. */
class TlsModuleTest {

    private final TlsModule module = new TlsModule(new ProcessRunner(), "testssl.sh");

    private static ScanContext ctx(String url, String... ips) throws Exception {
        URI uri = URI.create(url);
        List<InetAddress> addresses = new java.util.ArrayList<>();
        for (String ip : ips) {
            addresses.add(InetAddress.getByName(ip));
        }
        return new ScanContext(UUID.randomUUID(), ScanType.PASSIVE,
                new ValidatedTarget(uri, uri.getHost(), 443, addresses), null);
    }

    @Test
    void pinsTheValidatedIpv4AndPassesArgumentsAsAList() throws Exception {
        var cmd = module.command(ctx("https://exemplo.com/", "2606:4700::1111", "93.184.215.14"), Path.of("/w/tls.json"));

        assertThat(cmd).containsSubsequence("--ip", "93.184.215.14");
        assertThat(cmd).doesNotContain("-6");
        assertThat(cmd.getLast()).isEqualTo("exemplo.com:443");
        assertThat(cmd).containsSubsequence("--jsonfile", "/w/tls.json");
        assertThat(cmd).doesNotContain("-U", "--vulnerable", "-e", "--each-cipher");
    }

    @Test
    void usesIpv6FlagWhenOnlyIpv6() throws Exception {
        var cmd = module.command(ctx("https://exemplo.com/", "2606:4700::1111"), Path.of("/w/tls.json"));

        assertThat(cmd).containsSubsequence("--ip", "2606:4700:0:0:0:0:0:1111").contains("-6");
    }

    @Test
    void skipsPlainHttpTargets() throws Exception {
        assertThat(module.scan(ctx("http://exemplo.com/", "93.184.215.14"))).isEmpty();
    }
}
