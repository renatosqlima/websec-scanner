package com.websecscanner.security;

import java.net.InetAddress;
import java.net.URI;
import java.util.List;

/**
 * A URL that passed {@link TargetGuard}.
 *
 * @param uri normalized URL (lower-case scheme and host, default port omitted, no fragment)
 * @param host exact host, lower-case, no trailing dot
 * @param port effective port
 * @param addresses every address the host resolved to at validation time
 */
public record ValidatedTarget(URI uri, String host, int port, List<InetAddress> addresses) {

    public ValidatedTarget {
        addresses = List.copyOf(addresses);
    }
}
