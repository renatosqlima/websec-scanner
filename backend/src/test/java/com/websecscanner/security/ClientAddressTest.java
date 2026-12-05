package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ClientAddressTest {

    @Test
    void ipv4CountsPerAddress() {
        assertThat(ClientAddress.rateLimitKey("203.0.113.7")).isEqualTo("203.0.113.7");
    }

    @Test
    void ipv6CountsPerSlash64() {
        assertThat(ClientAddress.rateLimitKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd"))
                .isEqualTo(ClientAddress.rateLimitKey("2001:db8:1:2::1"))
                .isEqualTo("2001:db8:1:2:0:0:0:0/64");
        assertThat(ClientAddress.rateLimitKey("2001:db8:1:3::1")).isNotEqualTo(ClientAddress.rateLimitKey("2001:db8:1:2::1"));
    }

    @Test
    void neverResolvesNamesAndGroupsGarbage() {
        assertThat(ClientAddress.rateLimitKey("example.com")).isEqualTo("unknown");
        assertThat(ClientAddress.rateLimitKey(null)).isEqualTo("unknown");
        assertThat(ClientAddress.rateLimitKey("")).isEqualTo("unknown");
    }
}
