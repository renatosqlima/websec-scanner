package com.websecscanner.scanner.securitytxt;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Whether the site publishes {@code /.well-known/security.txt} (RFC 9116), the file that tells
 * researchers how to report a vulnerability. One GET, like a browser opening the address; redirects
 * are followed through the TargetGuard.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.security-txt.enabled", havingValue = "true", matchIfMissing = true)
public class SecurityTxtModule implements ScannerModule {

    static final String PATH = "/.well-known/security.txt";

    private final TargetGuard guard;
    private final GuardedHttpClient http;
    private final Clock clock;

    public SecurityTxtModule(TargetGuard guard, GuardedHttpClient http, Clock clock) {
        this.guard = guard;
        this.http = http;
        this.clock = clock;
    }

    @Override
    public String id() {
        return "security-txt";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        URI origin = ctx.target().uri();
        String url = origin.getScheme() + "://" + origin.getRawAuthority() + PATH;
        GuardedResponse response;
        try {
            response = http.get(guard.validate(url));
        } catch (TargetRejectedException e) {
            // A redirect to another host or to a blocked address: there is no file on this site.
            return SecurityTxtAnalyzer.analyze(url, 0, null, "", clock.instant());
        } catch (IOException e) {
            throw new ScannerException("security.txt request failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
        return SecurityTxtAnalyzer.analyze(url, response.statusCode(),
                response.headers().firstValue("Content-Type").orElse(null),
                new String(response.body(), StandardCharsets.UTF_8), clock.instant());
    }
}
