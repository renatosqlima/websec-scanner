package com.websecscanner.scanner;

import com.websecscanner.scan.ScanType;
import java.util.List;
import java.util.Set;

/** One family of checks. Returns only checkId, severity and evidence; texts live in the catalog. */
public interface ScannerModule {

    /** Short id such as "headers", "tls", "nuclei". */
    String id();

    Set<ScanType> supportedTypes();

    /** Whether this module has anything to do for this scan (beyond its type). */
    default boolean appliesTo(ScanContext ctx) {
        return true;
    }

    /**
     * Whether the module sends requests to the target site. Modules that only ask DNS or a third-party
     * API (email, dns, safe-browsing, lighthouse) say no, so they cannot make an unreachable site look
     * scanned.
     */
    default boolean contactsTarget() {
        return true;
    }

    List<ModuleFinding> scan(ScanContext ctx) throws ScannerException;
}
