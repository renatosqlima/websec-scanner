package com.websecscanner.scanner.dns;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.ZoneTransferException;
import org.xbill.DNS.ZoneTransferIn;

/**
 * AXFR over TCP port 53 with dnsjava, 10 s timeout. The caller passes an address that already went
 * through {@link com.websecscanner.security.BlockedAddresses}, so nothing here resolves a name.
 * Only the record count and a few owner names are kept; the zone itself is never stored.
 */
@Component
@Profile("worker")
public class DnsjavaAxfrClient implements AxfrClient {

    static final Duration TIMEOUT = Duration.ofSeconds(10);
    static final int MAX_RECORDS = 5000;
    static final int MAX_NAMES = 20;

    @Override
    public Optional<Transfer> transfer(String zone, InetAddress nameserver) throws InterruptedException {
        Name name;
        try {
            name = Name.fromString(zone.endsWith(".") ? zone : zone + ".");
        } catch (TextParseException e) {
            return Optional.empty();
        }
        Counter counter = new Counter();
        ZoneTransferIn axfr = ZoneTransferIn.newAXFR(name, new InetSocketAddress(nameserver, 53), null);
        axfr.setTimeout(TIMEOUT);
        try {
            axfr.run(counter);
        } catch (Limit e) {
            return Optional.of(new Transfer(counter.records, List.copyOf(counter.names), true));
        } catch (ZoneTransferException | IOException e) {
            return Optional.empty(); // refused (the expected answer), timeout or connection error
        }
        if (Thread.currentThread().isInterrupted()) {
            throw new InterruptedException();
        }
        return counter.records == 0 ? Optional.empty()
                : Optional.of(new Transfer(counter.records, List.copyOf(counter.names), false));
    }

    private static final class Limit extends ZoneTransferException {
        Limit() {
            super("record limit");
        }
    }

    private static final class Counter implements ZoneTransferIn.ZoneTransferHandler {
        int records;
        final Set<String> names = new LinkedHashSet<>();

        @Override
        public void startAXFR() {
        }

        @Override
        public void startIXFR() {
        }

        @Override
        public void startIXFRDeletes(Record soa) {
        }

        @Override
        public void startIXFRAdds(Record soa) {
        }

        @Override
        public void handleRecord(Record r) throws ZoneTransferException {
            records++;
            if (names.size() < MAX_NAMES) {
                String owner = r.getName().toString().toLowerCase(Locale.ROOT);
                names.add(owner.endsWith(".") ? owner.substring(0, owner.length() - 1) : owner);
            }
            if (records >= MAX_RECORDS) {
                throw new Limit();
            }
        }
    }
}
