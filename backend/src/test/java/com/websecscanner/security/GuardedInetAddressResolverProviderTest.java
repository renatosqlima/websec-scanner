package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class GuardedInetAddressResolverProviderTest {

    /** A DNS that answers each name with fixed addresses. */
    private static InetAddressResolver dns(Map<String, String> records) {
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                String ip = records.get(host);
                if (ip == null) {
                    throw new UnknownHostException(host);
                }
                return Stream.of(InetAddress.getByName(ip));
            }

            @Override
            public String lookupByAddress(byte[] addr) {
                return "x";
            }
        };
    }

    private static final InetAddressResolver.LookupPolicy ANY = InetAddressResolver.LookupPolicy.of(
            InetAddressResolver.LookupPolicy.IPV4 | InetAddressResolver.LookupPolicy.IPV6);

    private final InetAddressResolver resolver = new GuardedInetAddressResolverProvider.Filtering(dns(Map.of(
            "rebind.exemplo.com", "169.254.169.254",
            "privado.exemplo.com", "10.0.0.5",
            "publico.exemplo.com", "93.184.215.14",
            "postgres", "172.18.0.2",
            "db.interno.exemplo.com", "10.1.2.3")), Set.of("db.interno.exemplo.com"));

    @Test
    void dottedNamesThatResolveInsideTheNetworkFail() {
        assertThatThrownBy(() -> resolver.lookupByName("rebind.exemplo.com", ANY)).isInstanceOf(UnknownHostException.class);
        assertThatThrownBy(() -> resolver.lookupByName("PRIVADO.exemplo.com.", ANY)).isInstanceOf(UnknownHostException.class);
    }

    @Test
    void publicNamesAndInfrastructureResolve() throws UnknownHostException {
        assertThat(resolver.lookupByName("publico.exemplo.com", ANY)).hasSize(1);
        assertThat(resolver.lookupByName("postgres", ANY)).hasSize(1);
        assertThat(resolver.lookupByName("db.interno.exemplo.com", ANY)).hasSize(1);
    }

    @Test
    void internalHostsComeFromACommaSeparatedList() {
        assertThat(GuardedInetAddressResolverProvider.internalHosts(" DB.Exemplo.com., mq.exemplo.com ,"))
                .containsExactlyInAnyOrder("db.exemplo.com", "mq.exemplo.com");
        assertThat(GuardedInetAddressResolverProvider.internalHosts(null)).isEmpty();
    }

    @Test
    void theJvmUsesIt() throws UnknownHostException {
        InetAddress.getByName("localhost");
        assertThat(GuardedInetAddressResolverProvider.installed()).isTrue();
        assertThat(GuardedInetAddressResolverProvider.unfiltered("localhost")).isNotEmpty();
        assertThat(List.of(InetAddress.getAllByName("localhost"))).isNotEmpty();
    }
}
