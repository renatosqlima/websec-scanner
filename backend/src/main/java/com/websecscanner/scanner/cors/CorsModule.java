package com.websecscanner.scanner.cors;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.scanner.access.ScanCredentials;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * CORS: GETs to the scan URL (and, in an authenticated scan, up to 5 of account A's pages, without
 * the session) with Origins an attacker controls, to see whether the site trusts them. Each request
 * goes through the GuardedHttpClient without following redirects; only response headers are read.
 */
@Component
@Profile("worker")
public class CorsModule implements ScannerModule {

    static final int MAX_PAGES = 5;
    static final long PAUSE_MILLIS = 100;

    private final GuardedHttpClient http;
    private final TargetGuard guard;

    public CorsModule(GuardedHttpClient http, TargetGuard guard) {
        this.http = http;
        this.guard = guard;
    }

    @Override
    public String id() {
        return "cors";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        Map<String, ModuleFinding> findings = new LinkedHashMap<>();
        int answered = 0;
        try {
            for (ValidatedTarget page : pages(ctx)) {
                String scheme = page.uri().getScheme();
                String host = page.uri().getHost() + (page.uri().getPort() == -1 ? "" : ":" + page.uri().getPort());
                for (CorsAnalyzer.Probe probe : CorsAnalyzer.probes()) {
                    Optional<String> origin = probe.origin(scheme, host);
                    if (origin.isEmpty()) {
                        continue;
                    }
                    GuardedResponse response = http.exchange(page, "GET",
                            Map.of("Origin", origin.get(), "Accept", "application/json, text/html;q=0.9, */*;q=0.5"), null);
                    answered++;
                    Thread.sleep(PAUSE_MILLIS);
                    CorsAnalyzer.evaluate(probe, origin.get(), response.headers()).ifPresent(result -> {
                        String path = page.uri().getRawPath() == null || page.uri().getRawPath().isEmpty()
                                ? "/" : page.uri().getRawPath();
                        Map<String, Object> evidence = new LinkedHashMap<>();
                        evidence.put("url", page.uri().toString());
                        evidence.put("origin", origin.get());
                        evidence.put("allowOrigin", response.headers().firstValue("Access-Control-Allow-Origin").orElse(""));
                        evidence.put("allowCredentials",
                                response.headers().firstValue("Access-Control-Allow-Credentials").orElse(""));
                        // one finding per check and path, from the first probe that showed it
                        findings.putIfAbsent(result.checkId() + " " + path,
                                new ModuleFinding(result.checkId(), result.severity(), evidence, path));
                    });
                }
            }
        } catch (IOException e) {
            if (answered == 0) {
                throw new ScannerException("CORS request failed", e);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
        return new ArrayList<>(findings.values());
    }

    /** The scan URL, then account A's pages on the same host and port, without duplicates. */
    private List<ValidatedTarget> pages(ScanContext ctx) {
        Set<String> seen = new LinkedHashSet<>();
        List<ValidatedTarget> pages = new ArrayList<>();
        pages.add(ctx.target());
        seen.add(ctx.target().uri().toString());
        if (ctx.auth() != null && ctx.auth().credentials() != null) {
            ScanCredentials creds = ctx.auth().credentials();
            for (String url : creds.urls()) {
                if (pages.size() > MAX_PAGES) {
                    break;
                }
                try {
                    ValidatedTarget page = guard.validate(url);
                    if (page.host().equals(ctx.target().host()) && page.port() == ctx.target().port()
                            && seen.add(page.uri().toString())) {
                        pages.add(page);
                    }
                } catch (TargetRejectedException e) {
                    // the access-control module reports URLs it cannot use
                }
            }
        }
        return pages;
    }
}
