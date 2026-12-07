package com.websecscanner.scanner.dns;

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

/** CAA and DNSSEC of the target's host. Only DNS queries; nothing is sent to the site. */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.dns.enabled", havingValue = "true", matchIfMissing = true)
public class DnsModule implements ScannerModule {

    private final DnsQuery dns;

    public DnsModule(DnsQuery dns) {
        this.dns = dns;
    }

    @Override
    public boolean contactsTarget() {
        return false; // only DNS or a Google API, never the site
    }

    @Override
    public String id() {
        return "dns";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        return DnsAnalyzer.analyze(ctx.target().host(), dns);
    }
}
