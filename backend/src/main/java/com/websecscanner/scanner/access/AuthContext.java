package com.websecscanner.scanner.access;

/**
 * Authentication material of a scan that asked for it: the credentials, or why they could not be
 * opened (expired, tampered, key missing). Absent from scans that did not ask for it.
 */
public record AuthContext(ScanCredentials credentials, String problem) {

    public static AuthContext of(ScanCredentials credentials) {
        return new AuthContext(credentials, null);
    }

    public static AuthContext failed(String problem) {
        return new AuthContext(null, problem);
    }
}
