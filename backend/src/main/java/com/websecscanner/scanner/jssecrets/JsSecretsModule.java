package com.websecscanner.scanner.jssecrets;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.PageScript;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Credentials exposed to every visitor: looks for keys and tokens in the page HTML and in the
 * scripts it loads (the same ones {@code js-libs} reads, downloaded once per scan). Passive: it
 * reads only what a browser receives. Evidence never holds the whole value.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.js-secrets.enabled", havingValue = "true", matchIfMissing = true)
public class JsSecretsModule implements ScannerModule {

    static final int MAX_FINDINGS = 20;
    static final int MAX_SOURCES_IN_EVIDENCE = 3;

    @Override
    public String id() {
        return "js-secrets";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        GuardedResponse page = ctx.page().main();
        URI pageUri = page.target().uri();
        Map<String, String> sources = new LinkedHashMap<>(); // the HTML already holds the inline scripts
        sources.put(pageUri.toString(), new String(page.body(), StandardCharsets.UTF_8));
        for (PageScript script : ctx.page().scripts()) {
            if (!script.inline()) {
                sources.putIfAbsent(script.uri().toString(), script.content());
            }
        }
        return findings(sources);
    }

    /** One finding per distinct credential, with where it appears. */
    static List<ModuleFinding> findings(Map<String, String> sources) {
        Map<String, SecretScanner.Match> matches = new LinkedHashMap<>();
        Map<String, List<String>> where = new LinkedHashMap<>();
        sources.forEach((source, text) -> {
            for (SecretScanner.Match match : SecretScanner.scan(text)) {
                matches.putIfAbsent(match.hash(), match);
                List<String> list = where.computeIfAbsent(match.hash(), h -> new ArrayList<>());
                if (list.size() < MAX_SOURCES_IN_EVIDENCE) {
                    list.add(source);
                }
            }
        });
        List<ModuleFinding> findings = new ArrayList<>();
        for (SecretScanner.Match match : matches.values()) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("type", match.label());
            evidence.put("value", match.masked());
            evidence.put("urls", where.get(match.hash()));
            // The hash keeps the same key the same finding between scans without storing it.
            findings.add(new ModuleFinding(match.checkId(), match.severity(), evidence,
                    match.label() + ":" + match.hash().substring(0, 16)));
        }
        return findings;
    }
}
