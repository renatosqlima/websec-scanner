package com.websecscanner.scanner.dns;

import com.websecscanner.scanner.ScannerException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.xbill.DNS.ExtendedResolver;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Resolver;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.Type;

/** dnsjava through the system resolvers, 5 s timeout, no shared cache (each scan sees current records). */
@Component
@Profile("worker")
public class DnsjavaQuery implements DnsQuery {

    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final Resolver resolver;

    public DnsjavaQuery() {
        ExtendedResolver extended = new ExtendedResolver();
        extended.setTimeout(TIMEOUT);
        extended.setRetries(1);
        this.resolver = extended;
    }

    @Override
    public List<Answer> query(String name, String type) throws ScannerException {
        Lookup lookup;
        try {
            lookup = new Lookup(Name.fromString(name.endsWith(".") ? name : name + "."), Type.value(type));
        } catch (TextParseException e) {
            return List.of();
        }
        lookup.setResolver(resolver);
        lookup.setCache(null);
        Record[] records = lookup.run();
        return switch (lookup.getResult()) {
            case Lookup.SUCCESSFUL -> answers(records);
            case Lookup.HOST_NOT_FOUND, Lookup.TYPE_NOT_FOUND -> List.of();
            default -> throw new ScannerException("DNS lookup failed: " + lookup.getErrorString());
        };
    }

    @Override
    public boolean exists(String name) throws ScannerException {
        Lookup lookup;
        try {
            lookup = new Lookup(Name.fromString(name.endsWith(".") ? name : name + "."), Type.A);
        } catch (TextParseException e) {
            return false;
        }
        lookup.setResolver(resolver);
        lookup.setCache(null);
        lookup.run();
        return switch (lookup.getResult()) {
            case Lookup.SUCCESSFUL, Lookup.TYPE_NOT_FOUND -> true;
            case Lookup.HOST_NOT_FOUND -> false;
            default -> throw new ScannerException("DNS lookup failed: " + lookup.getErrorString());
        };
    }

    private static List<Answer> answers(Record[] records) {
        List<Answer> result = new ArrayList<>();
        for (Record record : records) {
            String owner = record.getName().toString().toLowerCase(Locale.ROOT);
            result.add(new Answer(owner.endsWith(".") ? owner.substring(0, owner.length() - 1) : owner,
                    Type.string(record.getType()), record.rdataToString()));
        }
        return result;
    }
}
