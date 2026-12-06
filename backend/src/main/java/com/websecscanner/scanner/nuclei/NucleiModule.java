package com.websecscanner.scanner.nuclei;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.BlockedAddresses;
import com.websecscanner.security.ProcessResult;
import com.websecscanner.security.ProcessRunner;
import com.websecscanner.security.ProcessSpec;
import com.websecscanner.security.ScanWorkspace;
import java.io.IOException;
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
 * Technologies, known CVEs, exposed files and panels and insecure configurations, with Nuclei.
 * Active scans only. The templates are pinned in the image and nothing is downloaded at run time.
 * Intensity is capped: HTTP templates only, a fixed set of tags, DoS/intrusive/fuzzing/brute-force
 * and login templates excluded, no out-of-band (interactsh) callbacks, a global rate limit, only
 * same-host redirects and a hard time limit.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.nuclei.enabled", havingValue = "true", matchIfMissing = true)
public class NucleiModule implements ScannerModule {

    /** What we look for. Everything else in the template set is left out. */
    static final List<String> TAGS = List.of("tech", "cve", "exposure", "misconfig", "panel", "config",
            "listing", "disclosure", "logs", "backup", "debug");
    /** Never run, even if a template also has one of {@link #TAGS}. */
    static final List<String> EXCLUDED_TAGS = List.of("dos", "intrusive", "fuzz", "fuzzing", "dast", "bruteforce",
            "brute-force", "default-login", "takeover", "oast", "osint", "headless");
    static final Duration MAX_TIME = Duration.ofMinutes(10);
    static final Duration TIMEOUT = MAX_TIME.plusMinutes(2); // nuclei stops itself at MAX_TIME
    static final int MAX_STDOUT_BYTES = 4 * 1024 * 1024;
    static final long MAX_JSONL_BYTES = 10L * 1024 * 1024;

    private final ProcessRunner runner;
    private final String executable;
    private final String templatesDir;
    private final int rateLimit;
    private final int concurrency;

    public NucleiModule(ProcessRunner runner,
            @Value("${scanner.tools.nuclei:nuclei}") String executable,
            @Value("${scanner.tools.nuclei-templates:/opt/nuclei-templates}") String templatesDir,
            @Value("${scanner.modules.nuclei.rate-limit:30}") int rateLimit,
            @Value("${scanner.modules.nuclei.concurrency:10}") int concurrency) {
        this.runner = runner;
        this.executable = executable;
        this.templatesDir = templatesDir;
        this.rateLimit = rateLimit;
        this.concurrency = concurrency;
    }

    @Override
    public String id() {
        return "nuclei";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        try (ScanWorkspace workspace = ScanWorkspace.create(ctx.scanId())) {
            Path out = workspace.dir().resolve("nuclei.jsonl");
            ProcessResult result = runner.run(new ProcessSpec(
                    command(ctx, out), workspace.dir(), TIMEOUT, MAX_STDOUT_BYTES));
            if (result.timedOut() || result.outputLimitExceeded()) {
                throw new ScannerException("nuclei did not finish");
            }
            if (result.exitCode() != 0) {
                throw new ScannerException("nuclei failed (exit " + result.exitCode() + ")");
            }
            if (!Files.isRegularFile(out)) {
                return List.of(); // nothing matched
            }
            if (Files.size(out) > MAX_JSONL_BYTES) {
                throw new ScannerException("nuclei output too large");
            }
            return NucleiParser.parse(Files.readString(out));
        } catch (IOException e) {
            throw new ScannerException("Could not run nuclei", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    List<String> command(ScanContext ctx, Path out) {
        List<String> cmd = new ArrayList<>(List.of(
                executable,
                "-target", ctx.target().uri().toString(),
                "-templates", templatesDir + "/http",
                "-type", "http",
                "-tags", String.join(",", TAGS),
                "-exclude-tags", String.join(",", EXCLUDED_TAGS),
                "-exclude-id", String.join(",", NucleiParser.DUPLICATE_TEMPLATES.stream().sorted().toList()),
                "-jsonl", "-output", out.toString(), "-omit-raw", "-omit-template",
                "-silent", "-no-color", "-disable-update-check", "-no-interactsh",
                "-follow-host-redirects",
                "-rate-limit", String.valueOf(rateLimit),
                "-concurrency", String.valueOf(concurrency),
                "-bulk-size", "1",
                "-timeout", "10", "-retries", "1",
                "-max-host-error", "30",
                "-max-time", MAX_TIME.toMinutes() + "m"));
        // Blocks requests to private and local addresses, including after DNS changes or redirects.
        // Only a target that itself sits on such an address (the test allowlist) runs without it.
        if (ctx.target().addresses().stream().noneMatch(BlockedAddresses::isBlocked)) {
            cmd.add("-restrict-local-network-access");
        }
        return List.copyOf(cmd);
    }
}
