package com.websecscanner.security;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;

/**
 * Addresses a scan must never reach: loopback, private, link-local (cloud metadata), CGNAT,
 * multicast, unspecified, reserved, and the IPv6 equivalents. IPv6 forms that embed an IPv4
 * address (mapped, compatible, NAT64, 6to4) are checked against the IPv4 rules.
 */
public final class BlockedAddresses {

    private record Cidr(byte[] network, int prefix) {

        static Cidr of(String cidr) {
            String[] parts = cidr.split("/");
            String[] octets = parts[0].split("\\.");
            byte[] net = new byte[4];
            for (int i = 0; i < 4; i++) {
                net[i] = (byte) Integer.parseInt(octets[i]);
            }
            return new Cidr(net, Integer.parseInt(parts[1]));
        }

        boolean contains(byte[] address) {
            int fullBytes = prefix / 8;
            int remainingBits = prefix % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (address[i] != network[i]) {
                    return false;
                }
            }
            if (remainingBits == 0) {
                return true;
            }
            int mask = 0xFF << (8 - remainingBits);
            return (address[fullBytes] & mask) == (network[fullBytes] & mask);
        }
    }

    private static final List<Cidr> BLOCKED_V4 = List.of(
            Cidr.of("0.0.0.0/8"),        // "this network", includes 0.0.0.0
            Cidr.of("10.0.0.0/8"),       // private
            Cidr.of("100.64.0.0/10"),    // CGNAT
            Cidr.of("127.0.0.0/8"),      // loopback
            Cidr.of("169.254.0.0/16"),   // link-local, cloud metadata (169.254.169.254)
            Cidr.of("172.16.0.0/12"),    // private
            Cidr.of("192.0.0.0/24"),     // IETF protocol assignments
            Cidr.of("192.0.2.0/24"),     // documentation (TEST-NET-1)
            Cidr.of("192.88.99.0/24"),   // 6to4 relay anycast (deprecated)
            Cidr.of("192.168.0.0/16"),   // private
            Cidr.of("198.18.0.0/15"),    // benchmarking
            Cidr.of("198.51.100.0/24"),  // documentation (TEST-NET-2)
            Cidr.of("203.0.113.0/24"),   // documentation (TEST-NET-3)
            Cidr.of("224.0.0.0/4"),      // multicast
            Cidr.of("240.0.0.0/4"));     // reserved, includes 255.255.255.255

    private BlockedAddresses() {
    }

    public static boolean isBlocked(InetAddress address) {
        return switch (address) {
            case Inet4Address v4 -> isBlockedV4(v4.getAddress());
            case Inet6Address v6 -> isBlockedV6(v6);
            default -> true;
        };
    }

    private static boolean isBlockedV4(byte[] bytes) {
        return BLOCKED_V4.stream().anyMatch(cidr -> cidr.contains(bytes));
    }

    private static boolean isBlockedV6(Inet6Address address) {
        byte[] b = address.getAddress();
        byte[] embedded = embeddedV4(b);
        if (embedded != null) {
            return isBlockedV4(embedded);
        }
        return address.isAnyLocalAddress()        // ::
                || address.isLoopbackAddress()    // ::1
                || address.isLinkLocalAddress()   // fe80::/10
                || address.isSiteLocalAddress()   // fec0::/10 (deprecated)
                || address.isMulticastAddress()   // ff00::/8
                || (b[0] & 0xFE) == 0xFC          // fc00::/7 unique local
                || isTeredoOrDocumentation(b)     // 2001::/32, 2001:db8::/32
                || ((b[0] & 0xFF) == 0x01 && allZero(b, 1, 8)); // 100::/64 discard-only
    }

    /** Returns the IPv4 address embedded in an IPv6 address, or null if there is none. */
    private static byte[] embeddedV4(byte[] b) {
        boolean firstTenZero = allZero(b, 0, 10);
        boolean mapped = firstTenZero && (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF; // ::ffff:0:0/96
        boolean compatible = firstTenZero && b[10] == 0 && b[11] == 0;                    // ::/96
        boolean nat64Prefix = (b[0] & 0xFF) == 0x00 && (b[1] & 0xFF) == 0x64
                && (b[2] & 0xFF) == 0xFF && (b[3] & 0xFF) == 0x9B;
        boolean nat64 = nat64Prefix && allZero(b, 4, 12);                                    // 64:ff9b::/96
        // 64:ff9b:1::/48, local-use NAT64 (RFC 8215): a network with it can reach private IPv4 this way.
        boolean localNat64 = nat64Prefix && b[4] == 0 && (b[5] & 0xFF) == 0x01;
        if (mapped || compatible || nat64 || localNat64) {
            return Arrays.copyOfRange(b, 12, 16);
        }
        if ((b[0] & 0xFF) == 0x20 && (b[1] & 0xFF) == 0x02) {                              // 2002::/16 6to4
            return Arrays.copyOfRange(b, 2, 6);
        }
        return null;
    }

    /** Teredo (2001::/32, an IPv4 tunnel) and documentation (2001:db8::/32) are never real targets. */
    private static boolean isTeredoOrDocumentation(byte[] b) {
        if ((b[0] & 0xFF) != 0x20 || (b[1] & 0xFF) != 0x01) {
            return false;
        }
        boolean teredo = b[2] == 0 && b[3] == 0;
        boolean documentation = (b[2] & 0xFF) == 0x0D && (b[3] & 0xFF) == 0xB8;
        return teredo || documentation;
    }

    private static boolean allZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        return true;
    }
}
