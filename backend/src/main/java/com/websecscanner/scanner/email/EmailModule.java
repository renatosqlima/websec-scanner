package com.websecscanner.scanner.email;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** SPF, DMARC and DKIM of the target's domain. Only DNS queries; nothing is sent to the site. */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.email.enabled", havingValue = "true", matchIfMissing = true)
public class EmailModule implements ScannerModule {

    private final TxtLookup dns;

    public EmailModule(TxtLookup dns) {
        this.dns = dns;
    }

    @Override
    public boolean contactsTarget() {
        return false; // only DNS or a Google API, never the site
    }

    @Override
    public String id() {
        return "email";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        return EmailAnalyzer.analyze(emailDomain(ctx.target().host()), dns);
    }

    /** Mail is usually sent from the bare domain, not from "www". */
    static String emailDomain(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        return h.startsWith("www.") && h.indexOf('.', 4) > 0 ? h.substring(4) : h;
    }
}
