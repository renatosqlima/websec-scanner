package com.websecscanner.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Every address of a host, unfiltered: the {@link TargetGuard} decides, and reports blocked
 * addresses as such. Connections are still filtered by {@link GuardedInetAddressResolverProvider}.
 */
@Component
class DnsHostResolver implements HostResolver {

    @Override
    public List<InetAddress> resolve(String host) throws UnknownHostException {
        return GuardedInetAddressResolverProvider.unfiltered(host);
    }
}
