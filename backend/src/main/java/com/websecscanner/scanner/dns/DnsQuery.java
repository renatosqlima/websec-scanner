package com.websecscanner.scanner.dns;

import com.websecscanner.scanner.ScannerException;
import java.util.List;

/** Records of one type for a DNS name, after the resolver followed any CNAME. Empty when there are none. */
@FunctionalInterface
public interface DnsQuery {

    /** One answer record: owner name (without the trailing dot), type mnemonic and data. */
    record Answer(String name, String type, String data) {
    }

    List<Answer> query(String name, String type) throws ScannerException;

    /** Whether the name exists at all (false only for NXDOMAIN). */
    default boolean exists(String name) throws ScannerException {
        return !query(name, "A").isEmpty() || !query(name, "AAAA").isEmpty() || !query(name, "CNAME").isEmpty();
    }
}
