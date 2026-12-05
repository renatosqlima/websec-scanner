package com.websecscanner.scanner;

import com.websecscanner.security.GuardedResponse;
import java.util.Optional;

/**
 * The target's page as a browser would load it, fetched once per scan and shared by the passive
 * modules.
 */
public interface TargetPage {

    /** GET of the target URL, after redirects (each one checked by the TargetGuard). */
    GuardedResponse main() throws ScannerException;

    /**
     * GET of {@code http://<host>/}, to see whether plain HTTP redirects to HTTPS. Empty when the
     * host does not answer on port 80 or the redirect chain is refused.
     */
    Optional<GuardedResponse> httpVariant();
}
