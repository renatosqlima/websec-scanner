package com.websecscanner.scanner.jslibs;

import com.websecscanner.finding.Severity;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.ProcessResult;
import com.websecscanner.security.ProcessRunner;
import com.websecscanner.security.ProcessSpec;
import com.websecscanner.security.ScanWorkspace;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * JavaScript libraries with known vulnerabilities, with retire.js. Downloads only the scripts the
 * page references (each URL through the TargetGuard, like a browser would load them), saves them
 * and the larger inline scripts in the scan workspace and runs retire.js on that folder.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.js-libs.enabled", havingValue = "true", matchIfMissing = true)
public class JsLibsModule implements ScannerModule {

    public static final String VULNERABLE_LIBRARY = "js-libs.vulnerable-library";

    private static final Logger log = LoggerFactory.getLogger(JsLibsModule.class);
    static final Duration TIMEOUT = Duration.ofMinutes(3);
    static final Duration DOWNLOAD_BUDGET = Duration.ofMinutes(2);
    static final int MAX_STDOUT_BYTES = 1024 * 1024;
    static final long MAX_JSON_BYTES = 5L * 1024 * 1024;
    static final int MAX_VULNERABILITIES_IN_EVIDENCE = 10;
    static final int MAX_URLS_IN_EVIDENCE = 5;
    private static final Pattern SAFE_NAME = Pattern.compile("[^A-Za-z0-9._-]");

    private final ProcessRunner runner;
    private final GuardedHttpClient http;
    private final TargetGuard guard;
    private final String executable;
    private final Path cacheDir;

    public JsLibsModule(ProcessRunner runner, GuardedHttpClient http, TargetGuard guard,
            @Value("${scanner.tools.retire:retire}") String executable,
            @Value("${scanner.tools.retire-cache-dir:${java.io.tmpdir}/websec-retire-cache}") String cacheDir) {
        this.runner = runner;
        this.http = http;
        this.guard = guard;
        this.executable = executable;
        this.cacheDir = Path.of(cacheDir);
    }

    @Override
    public String id() {
        return "js-libs";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        GuardedResponse page = ctx.page().main();
        if (!isHtml(page)) {
            return List.of();
        }
        ScriptExtractor.Scripts scripts = ScriptExtractor.extract(
                new String(page.body(), StandardCharsets.UTF_8), page.target().uri());
        if (scripts.external().isEmpty() && scripts.inline().isEmpty()) {
            return List.of();
        }
        try (ScanWorkspace workspace = ScanWorkspace.create(ctx.scanId())) {
            Path scriptsDir = Files.createDirectory(workspace.dir().resolve("js"));
            Map<String, String> sources = saveScripts(scripts, page.target().uri(), scriptsDir);
            if (sources.isEmpty()) {
                return List.of();
            }
            Path json = workspace.dir().resolve("retire.json");
            ProcessResult result = runner.run(new ProcessSpec(
                    command(scriptsDir, json), workspace.dir(), TIMEOUT, MAX_STDOUT_BYTES));
            if (result.timedOut() || result.outputLimitExceeded()) {
                throw new ScannerException("retire.js did not finish");
            }
            if (!Files.isRegularFile(json) || Files.size(json) == 0 || Files.size(json) > MAX_JSON_BYTES) {
                throw new ScannerException("retire.js produced no usable JSON (exit " + result.exitCode() + ")");
            }
            return toFindings(RetireParser.parse(Files.readString(json)), scriptsDir, sources);
        } catch (IOException e) {
            throw new ScannerException("Could not run retire.js", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    List<String> command(Path scriptsDir, Path json) throws IOException {
        return List.of(executable,
                "--path", scriptsDir.toString(),
                "--outputformat", "json",
                "--outputpath", json.toString(),
                "--cachedir", cacheDir().toString(),
                "--exitwith", "0");
    }

    /** The vulnerability repository is cached between scans (retire.js refreshes it itself). */
    private Path cacheDir() throws IOException {
        if (!Files.isDirectory(cacheDir)) {
            try {
                Files.createDirectories(cacheDir,
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            } catch (UnsupportedOperationException e) {
                Files.createDirectories(cacheDir);
            }
        }
        return cacheDir;
    }

    /**
     * Saves each script as {@code <n>/<file name>} (retire.js also detects libraries by file name)
     * and returns the folder name -> where the script came from.
     */
    Map<String, String> saveScripts(ScriptExtractor.Scripts scripts, URI pageUri, Path dir)
            throws IOException, InterruptedException {
        Map<String, String> sources = new LinkedHashMap<>();
        Instant deadline = Instant.now().plus(DOWNLOAD_BUDGET);
        int n = 0;
        for (URI uri : scripts.external()) {
            if (Instant.now().isAfter(deadline)) {
                break;
            }
            byte[] body = download(uri);
            if (body == null) {
                continue;
            }
            String folder = String.valueOf(n++);
            Path file = Files.createDirectory(dir.resolve(folder)).resolve(fileName(uri));
            Files.write(file, body);
            sources.put(folder, uri.toString());
        }
        for (String inline : scripts.inline()) {
            String folder = String.valueOf(n++);
            Files.writeString(Files.createDirectory(dir.resolve(folder)).resolve("inline.js"), inline);
            sources.put(folder, pageUri + " (script inline)");
        }
        return sources;
    }

    /** Null when the script cannot be loaded or its URL is not allowed. */
    private byte[] download(URI uri) throws InterruptedException {
        try {
            ValidatedTarget target = guard.validate(uri.toString());
            GuardedResponse response = http.get(target);
            return response.statusCode() == 200 && response.body().length > 0 ? response.body() : null;
        } catch (TargetRejectedException e) {
            log.debug("Script URL rejected: {}", e.reason());
            return null;
        } catch (IOException e) {
            return null;
        }
    }

    static String fileName(URI uri) {
        String path = uri.getPath() == null ? "" : uri.getPath();
        String last = path.substring(path.lastIndexOf('/') + 1);
        String safe = SAFE_NAME.matcher(last).replaceAll("_");
        if (safe.isEmpty() || safe.startsWith(".")) {
            safe = "script" + safe;
        }
        if (safe.length() > 100) {
            safe = safe.substring(safe.length() - 100);
        }
        return safe.toLowerCase(Locale.ROOT).endsWith(".js") ? safe : safe + ".js";
    }

    /** One finding per component; several copies (e.g. two pages' bundles) share it. */
    static List<ModuleFinding> toFindings(List<RetireParser.Detection> detections, Path scriptsDir,
            Map<String, String> sources) {
        record Group(String component, List<String> versions, List<String> urls, Map<String, RetireParser.Vulnerability> vulns) {
        }
        Map<String, Group> byComponent = new LinkedHashMap<>();
        for (RetireParser.Detection d : detections) {
            Group g = byComponent.computeIfAbsent(d.component(),
                    c -> new Group(c, new ArrayList<>(), new ArrayList<>(), new LinkedHashMap<>()));
            if (!d.version().isEmpty() && !g.versions().contains(d.version())) {
                g.versions().add(d.version());
            }
            String source = source(d.file(), scriptsDir, sources);
            if (source != null && !g.urls().contains(source)) {
                g.urls().add(source);
            }
            for (RetireParser.Vulnerability v : d.vulnerabilities()) {
                g.vulns().putIfAbsent(v.summary() + v.cves(), v);
            }
        }
        List<ModuleFinding> findings = new ArrayList<>();
        for (Group g : byComponent.values()) {
            List<RetireParser.Vulnerability> vulns = g.vulns().values().stream()
                    .sorted((a, b) -> a.severity().compareTo(b.severity())).toList();
            Severity severity = vulns.getFirst().severity();
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("library", g.component());
            evidence.put("versions", List.copyOf(g.versions()));
            evidence.put("urls", g.urls().stream().limit(MAX_URLS_IN_EVIDENCE).toList());
            evidence.put("vulnerabilityCount", vulns.size());
            evidence.put("vulnerabilities", vulns.stream().limit(MAX_VULNERABILITIES_IN_EVIDENCE)
                    .map(JsLibsModule::vulnerabilityEvidence).toList());
            findings.add(new ModuleFinding(VULNERABLE_LIBRARY, severity, evidence, g.component()));
        }
        return findings;
    }

    private static Map<String, Object> vulnerabilityEvidence(RetireParser.Vulnerability v) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("severity", v.severity().name());
        e.put("summary", v.summary());
        if (!v.cves().isEmpty()) {
            e.put("cves", v.cves());
        }
        if (v.fixedIn() != null) {
            e.put("fixedIn", v.fixedIn());
        }
        if (v.reference() != null) {
            e.put("reference", v.reference());
        }
        return e;
    }

    /** {@code <scriptsDir>/<folder>/<file>} -> the URL saved for that folder. */
    private static String source(String file, Path scriptsDir, Map<String, String> sources) {
        try {
            Path relative = scriptsDir.toAbsolutePath().relativize(Path.of(file).toAbsolutePath());
            return relative.getNameCount() >= 1 ? sources.get(relative.getName(0).toString()) : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isHtml(GuardedResponse page) {
        String type = page.headers().firstValue("content-type").orElse("text/html");
        return type.toLowerCase(Locale.ROOT).contains("html");
    }
}
