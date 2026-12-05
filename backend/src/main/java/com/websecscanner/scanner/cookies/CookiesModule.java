package com.websecscanner.scanner.cookies;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedResponse;
import java.util.List;
import java.util.Set;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Secure, HttpOnly and SameSite flags of the cookies the page sets. */
@Component
@Profile("worker")
public class CookiesModule implements ScannerModule {

    @Override
    public String id() {
        return "cookies";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        GuardedResponse page = ctx.page().main();
        return CookiesAnalyzer.analyze(page.target().uri(), page.headers());
    }
}
