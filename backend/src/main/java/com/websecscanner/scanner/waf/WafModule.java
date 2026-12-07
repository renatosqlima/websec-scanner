package com.websecscanner.scanner.waf;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.util.List;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Which CDN or WAF serves the page, from the response the scan already fetched (informational). */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.waf.enabled", havingValue = "true", matchIfMissing = true)
public class WafModule implements ScannerModule {

    @Override
    public String id() {
        return "waf";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        return WafDetector.analyze(ctx.page().main().headers());
    }
}
