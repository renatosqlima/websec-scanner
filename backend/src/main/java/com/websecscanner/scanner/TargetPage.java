package com.websecscanner.scanner;

import com.websecscanner.security.GuardedResponse;
import java.util.List;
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

    /**
     * The scripts of the page, when it is HTML: up to 30 external ones, each downloaded through the
     * TargetGuard (failures are skipped), and up to 20 inline ones. Fetched once, shared by modules.
     */
    List<PageScript> scripts() throws ScannerException;
}
