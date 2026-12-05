package com.websecscanner.scanner.email;

import com.websecscanner.scanner.ScannerException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.xbill.DNS.ExtendedResolver;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Resolver;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.Type;

/**
 * TXT lookups with dnsjava, through the system resolvers, with a short timeout and no shared cache
 * (each scan sees the current records).
 */
@Component
@Profile("worker")
public class DnsTxtLookup implements TxtLookup {

    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final Resolver resolver;

    public DnsTxtLookup() {
        ExtendedResolver extended = new ExtendedResolver();
        extended.setTimeout(TIMEOUT);
        extended.setRetries(1);
        this.resolver = extended;
    }

    @Override
    public List<String> txt(String name) throws ScannerException {
        Lookup lookup;
        try {
            lookup = new Lookup(Name.fromString(name.endsWith(".") ? name : name + "."), Type.TXT);
        } catch (TextParseException e) {
            return List.of(); // not a valid DNS name (e.g. a malformed SPF include): nothing there
        }
        lookup.setResolver(resolver);
        lookup.setCache(null);
        Record[] records = lookup.run();
        return switch (lookup.getResult()) {
            case Lookup.SUCCESSFUL -> join(records);
            case Lookup.HOST_NOT_FOUND, Lookup.TYPE_NOT_FOUND -> List.of();
            default -> throw new ScannerException("DNS lookup failed: " + lookup.getErrorString());
        };
    }

    private static List<String> join(Record[] records) {
        List<String> result = new ArrayList<>();
        for (Record record : records) {
            if (record instanceof TXTRecord txt) {
                result.add(String.join("", txt.getStrings()));
            }
        }
        return result;
    }
}
