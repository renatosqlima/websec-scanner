package com.websecscanner.scanner.content;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Subresource Integrity, mixed content and insecure forms in the page's HTML. */
@Component
@Profile("worker")
public class ContentModule implements ScannerModule {

    @Override
    public String id() {
        return "content";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        GuardedResponse page = ctx.page().main();
        String type = page.headers().firstValue("content-type").orElse("text/html").toLowerCase(Locale.ROOT);
        if (!type.contains("html")) {
            return List.of();
        }
        boolean upgrades = page.headers().allValues("content-security-policy").stream()
                .anyMatch(csp -> csp.toLowerCase(Locale.ROOT).contains("upgrade-insecure-requests"));
        return ContentAnalyzer.analyze(new String(page.body(), StandardCharsets.UTF_8), page.target().uri(), upgrades);
    }
}
