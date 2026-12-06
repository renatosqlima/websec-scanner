package com.websecscanner.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import org.springframework.stereotype.Component;

/**
 * Refuses to start when the JVM is not using {@link GuardedInetAddressResolverProvider}: without
 * it, DNS rebinding could take a scan's requests into the internal network.
 */
@Component
class ResolverGuardCheck {

    ResolverGuardCheck() throws UnknownHostException {
        InetAddress.getByName("localhost"); // makes sure the JVM has picked its resolver
        if (!GuardedInetAddressResolverProvider.installed()) {
            throw new IllegalStateException("The guarded DNS resolver is not installed (META-INF/services "
                    + "java.net.spi.InetAddressResolverProvider); refusing to start without the DNS rebinding check");
        }
    }
}
