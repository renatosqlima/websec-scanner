package com.websecscanner.scanner.tls;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.ProcessResult;
import com.websecscanner.security.ProcessRunner;
import com.websecscanner.security.ProcessSpec;
import com.websecscanner.security.ScanWorkspace;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * TLS versions, cipher categories and certificate, with testssl.sh. Runs only the checks a normal
 * handshake would see (-p protocols, -s cipher categories, -S server defaults/certificate); no
 * vulnerability probes. testssl.sh connects to the IP validated by the TargetGuard ({@code --ip}),
 * so a DNS change after validation cannot redirect it.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.tls.enabled", havingValue = "true", matchIfMissing = true)
public class TlsModule implements ScannerModule {

    static final Duration TIMEOUT = Duration.ofMinutes(5);
    static final int MAX_STDOUT_BYTES = 2 * 1024 * 1024;
    static final long MAX_JSON_BYTES = 5L * 1024 * 1024;

    private final ProcessRunner runner;
    private final String executable;

    public TlsModule(ProcessRunner runner, @Value("${scanner.tools.testssl:testssl.sh}") String executable) {
        this.runner = runner;
        this.executable = executable;
    }

    @Override
    public String id() {
        return "tls";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        if (!"https".equals(ctx.target().uri().getScheme())) {
            return List.of(); // no TLS to test; headers.no-https covers it
        }
        try (ScanWorkspace workspace = ScanWorkspace.create(ctx.scanId())) {
            Path json = workspace.dir().resolve("tls.json");
            ProcessResult result = runner.run(new ProcessSpec(
                    command(ctx, json), workspace.dir(), TIMEOUT, MAX_STDOUT_BYTES));
            if (result.timedOut() || result.outputLimitExceeded()) {
                throw new ScannerException("testssl.sh did not finish");
            }
            if (!Files.isRegularFile(json) || Files.size(json) == 0 || Files.size(json) > MAX_JSON_BYTES) {
                throw new ScannerException("testssl.sh produced no usable JSON (exit " + result.exitCode() + ")");
            }
            return TestsslParser.parse(Files.readString(json));
        } catch (IOException e) {
            throw new ScannerException("Could not run testssl.sh", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    List<String> command(ScanContext ctx, Path json) {
        InetAddress ip = pickAddress(ctx.target().addresses());
        List<String> cmd = new ArrayList<>(List.of(
                executable,
                "--protocols", "--std", "--server-defaults",
                "--quiet", "--warnings", "off", "--color", "0", "--sneaky",
                "--connect-timeout", "10", "--openssl-timeout", "10",
                "--jsonfile", json.toString(),
                "--ip", ip.getHostAddress()));
        if (ip instanceof Inet6Address) {
            cmd.add("-6");
        }
        cmd.add(ctx.target().host() + ":" + ctx.target().port());
        return cmd;
    }

    /** Prefers IPv4 (more widely reachable from containers). */
    static InetAddress pickAddress(List<InetAddress> addresses) {
        return addresses.stream().filter(a -> a instanceof Inet4Address).findFirst()
                .orElseGet(addresses::getFirst);
    }
}
