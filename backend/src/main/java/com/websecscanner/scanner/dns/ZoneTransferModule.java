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

/**
 * Zone transfer (AXFR) on the zone's nameservers. Active scans only: asking a server for the whole
 * zone is more than a browser does, so it needs the verified domain.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.zone-transfer.enabled", havingValue = "true", matchIfMissing = true)
public class ZoneTransferModule implements ScannerModule {

    private final DnsQuery dns;
    private final AxfrClient axfr;

    public ZoneTransferModule(DnsQuery dns, AxfrClient axfr) {
        this.dns = dns;
        this.axfr = axfr;
    }

    @Override
    public String id() {
        return "zone-transfer";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.ACTIVE);
    }

    @Override
    public boolean contactsTarget() {
        return false; // only the zone's nameservers
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        try {
            return ZoneTransferCheck.run(ctx.target().host(), dns, axfr);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }
}
