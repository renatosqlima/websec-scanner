package com.websecscanner.scanner.subdomains;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.scanner.dns.DnsQuery;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Subdomains from Certificate Transparency logs and subdomain takeover. The domain is the host
 * without a leading {@code www.}. Subdomains get DNS queries and, only when a CNAME points to a
 * known hosting service, one GET of their home page through the TargetGuard (like a browser
 * opening it), 100 ms apart, within a 3 minute budget.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.subdomains.enabled", havingValue = "true", matchIfMissing = true)
public class SubdomainsModule implements ScannerModule {

    static final Duration BUDGET = Duration.ofMinutes(3);
    static final Duration PROBE_DELAY = Duration.ofMillis(100);

    private final CertSpotterClient ct;
    private final DnsQuery dns;
    private final TargetGuard guard;
    private final GuardedHttpClient http;
    private final Clock clock;

    public SubdomainsModule(CertSpotterClient ct, DnsQuery dns, TargetGuard guard, GuardedHttpClient http,
            Clock clock) {
        this.ct = ct;
        this.dns = dns;
        this.guard = guard;
        this.http = http;
        this.clock = clock;
    }

    @Override
    public String id() {
        return "subdomains";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public boolean contactsTarget() {
        return false; // Cert Spotter, DNS and other subdomains, never the scanned page
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        String host = ctx.target().host().toLowerCase(Locale.ROOT);
        String domain = host.startsWith("www.") ? host.substring(4) : host;
        try {
            Set<String> names = ct.names(domain);
            return SubdomainAnalyzer.analyze(domain, names, dns, this::probe, clock, clock.instant().plus(BUDGET));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    private Optional<String> probe(String host) throws InterruptedException {
        Thread.sleep(PROBE_DELAY);
        for (String scheme : List.of("https", "http")) {
            try {
                GuardedResponse response = http.get(guard.validate(scheme + "://" + host + "/"));
                return Optional.of(new String(response.body(), StandardCharsets.UTF_8));
            } catch (TargetRejectedException | IOException e) {
                // try plain HTTP, then give up: an unreachable page proves nothing
            }
        }
        return Optional.empty();
    }
}
