package com.websecscanner.security;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Key that identifies a client for rate limiting. IPv4 counts per address; IPv6 per /64, because a
 * single customer usually gets a whole /64 and could rotate addresses inside it.
 *
 * <p>The address comes from {@code request.getRemoteAddr()}. Behind Nginx it is right only with
 * {@code server.forward-headers-strategy=native}: Tomcat's RemoteIpValve then takes the rightmost
 * address that is not an internal proxy, which the client cannot forge.
 */
public final class ClientAddress {

    private ClientAddress() {
    }

    public static String rateLimitKey(String remoteAddr) {
        if (remoteAddr == null || remoteAddr.isBlank()) {
            return "unknown";
        }
        try {
            // Only literals reach here (no DNS lookup): remoteAddr is always an IP.
            InetAddress address = InetAddress.ofLiteral(remoteAddr.trim());
            if (address instanceof Inet6Address) {
                byte[] bytes = address.getAddress();
                for (int i = 8; i < 16; i++) {
                    bytes[i] = 0;
                }
                return InetAddress.getByAddress(bytes).getHostAddress() + "/64";
            }
            return address.getHostAddress();
        } catch (IllegalArgumentException | UnknownHostException e) {
            return "unknown";
        }
    }
}
