package com.websecscanner.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** In-memory DNS for tests. Unknown names fail like a real NXDOMAIN. */
final class FakeResolver implements HostResolver {

    private final Map<String, List<InetAddress>> records = new HashMap<>();

    FakeResolver with(String host, String... ips) {
        records.put(host, java.util.Arrays.stream(ips).map(FakeResolver::ip).toList());
        return this;
    }

    @Override
    public List<InetAddress> resolve(String host) throws UnknownHostException {
        List<InetAddress> found = records.get(host);
        if (found == null) {
            throw new UnknownHostException(host);
        }
        return found;
    }

    static InetAddress ip(String literal) {
        try {
            return InetAddress.getByName(literal); // literal: no DNS lookup
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }
}
