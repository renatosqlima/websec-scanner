package com.websecscanner.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Second check against DNS rebinding, for every connection the JVM opens. {@link TargetGuard}
 * validates the addresses of a target, but the JDK HttpClient resolves the name again when it
 * connects; a name that answers with a public address first and an internal one later would slip
 * through. Installed as the JVM-wide resolver (META-INF/services), this refuses any multi-label
 * name that resolves to a {@link BlockedAddresses blocked address}, so that second resolution fails
 * instead of connecting inside the network.
 *
 * <p>Infrastructure names are left alone: single-label names (Docker services such as
 * {@code postgres}, {@code rabbitmq}, {@code zap}, and {@code localhost}) and the names in the
 * environment variable {@code SCANNER_INTERNAL_HOSTS} (comma separated, for a database or broker
 * reached by a dotted name on a private address). Targets can never be single-label names: the
 * TargetGuard refuses them.
 */
public final class GuardedInetAddressResolverProvider extends InetAddressResolverProvider {

    static final String INTERNAL_HOSTS_ENV = "SCANNER_INTERNAL_HOSTS";

    private static volatile InetAddressResolver builtin;

    @Override
    public InetAddressResolver get(Configuration configuration) {
        builtin = configuration.builtinResolver();
        return new Filtering(configuration.builtinResolver(), internalHosts(System.getenv(INTERNAL_HOSTS_ENV)));
    }

    @Override
    public String name() {
        return "websec-guarded-resolver";
    }

    /** True once the JVM uses this resolver (checked at startup by {@link ResolverGuardCheck}). */
    static boolean installed() {
        return builtin != null;
    }

    /**
     * Every address of a host without the filter, so the {@link TargetGuard} can say "blocked
     * address" instead of "does not resolve". Falls back to the JDK lookup when not installed.
     */
    static List<InetAddress> unfiltered(String host) throws UnknownHostException {
        InetAddressResolver resolver = builtin;
        if (resolver == null) {
            return List.of(InetAddress.getAllByName(host));
        }
        return resolver.lookupByName(host, InetAddressResolver.LookupPolicy.of(
                InetAddressResolver.LookupPolicy.IPV4 | InetAddressResolver.LookupPolicy.IPV6)).toList();
    }

    static Set<String> internalHosts(String value) {
        if (value == null || value.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(value.split(","))
                .map(h -> normalize(h.strip()))
                .filter(h -> !h.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    private static String normalize(String host) {
        String lower = host.toLowerCase(Locale.ROOT);
        return lower.endsWith(".") ? lower.substring(0, lower.length() - 1) : lower;
    }

    static final class Filtering implements InetAddressResolver {

        private final InetAddressResolver delegate;
        private final Set<String> internalHosts;

        Filtering(InetAddressResolver delegate, Set<String> internalHosts) {
            this.delegate = delegate;
            this.internalHosts = internalHosts;
        }

        @Override
        public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
            List<InetAddress> addresses = delegate.lookupByName(host, policy).toList();
            String name = normalize(host);
            boolean infrastructure = !name.contains(".") || internalHosts.contains(name);
            if (!infrastructure && addresses.stream().anyMatch(BlockedAddresses::isBlocked)) {
                throw new UnknownHostException(name + ": blocked address");
            }
            return addresses.stream();
        }

        @Override
        public String lookupByAddress(byte[] addr) throws UnknownHostException {
            return delegate.lookupByAddress(addr);
        }
    }
}
