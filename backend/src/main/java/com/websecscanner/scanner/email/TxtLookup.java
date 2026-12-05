package com.websecscanner.scanner.email;

import com.websecscanner.scanner.ScannerException;
import java.util.List;

/** TXT records of a DNS name (each record's strings already joined). Empty when the name has none. */
@FunctionalInterface
public interface TxtLookup {

    List<String> txt(String name) throws ScannerException;
}
