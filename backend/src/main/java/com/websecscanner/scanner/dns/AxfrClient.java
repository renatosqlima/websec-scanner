package com.websecscanner.scanner.dns;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

/** Asks one nameserver for a full copy of a zone (AXFR). */
@FunctionalInterface
public interface AxfrClient {

    /**
     * @param records how many records came back (stops counting at the limit)
     * @param names the first distinct owner names, for the evidence
     * @param truncated the transfer was cut at the record limit
     */
    record Transfer(int records, List<String> names, boolean truncated) {
    }

    /** Empty when the server refuses, fails or does not answer. */
    Optional<Transfer> transfer(String zone, InetAddress nameserver) throws InterruptedException;
}
