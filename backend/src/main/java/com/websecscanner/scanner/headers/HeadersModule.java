package com.websecscanner.scanner.headers;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Security headers of the page and the HTTP to HTTPS redirect. */
@Component
@Profile("worker")
public class HeadersModule implements ScannerModule {

    @Override
    public String id() {
        return "headers";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        GuardedResponse page = ctx.page().main();
        List<ModuleFinding> findings = new ArrayList<>(HeadersAnalyzer.analyze(page.target().uri(), page.headers()));
        if ("https".equals(page.target().uri().getScheme())) {
            ctx.page().httpVariant()
                    .flatMap(http -> HeadersAnalyzer.analyzeHttpVariant(http.target().uri(), http.statusCode()))
                    .ifPresent(findings::add);
        }
        return findings;
    }
}
