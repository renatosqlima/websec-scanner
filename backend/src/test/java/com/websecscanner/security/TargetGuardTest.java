package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.websecscanner.config.ScannerProperties;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.env.MockEnvironment;

class TargetGuardTest {

    private static final String PUBLIC_V4 = "93.184.215.14";
    private static final String PUBLIC_V6 = "2606:2800:21f:cb07:6820:80da:af6b:8b2c";

    private final FakeResolver dns = new FakeResolver()
            .with("exemplo.com", PUBLIC_V4)
            .with("www.exemplo.com", PUBLIC_V4, PUBLIC_V6);

    private TargetGuard guard() {
        return new TargetGuard(dns, new ScannerProperties(List.of()), new MockEnvironment());
    }

    private void assertRejected(String url, RejectionReason reason) {
        assertThatThrownBy(() -> guard().validate(url))
                .isInstanceOfSatisfying(TargetRejectedException.class,
                        e -> assertThat(e.reason()).isEqualTo(reason));
    }

    @Test
    void acceptsPublicHttpsUrlAndNormalizesIt() {
        ValidatedTarget target = guard().validate("  HTTPS://WWW.Exemplo.COM./login?next=%2Fhome#top ");

        assertThat(target.uri()).hasToString("https://www.exemplo.com/login?next=%2Fhome");
        assertThat(target.host()).isEqualTo("www.exemplo.com");
        assertThat(target.port()).isEqualTo(443);
        assertThat(target.addresses()).hasSize(2);
    }

    @Test
    void acceptsHttpOnPort80AndDropsDefaultPort() {
        ValidatedTarget target = guard().validate("http://exemplo.com:80");

        assertThat(target.uri()).hasToString("http://exemplo.com/");
        assertThat(target.port()).isEqualTo(80);
    }

    @Test
    void acceptsHttpsOnPort80() {
        assertThat(guard().validate("https://exemplo.com:80/").uri())
                .hasToString("https://exemplo.com:80/");
    }

    @ParameterizedTest
    @ValueSource(strings = {"ftp://exemplo.com/", "file:///etc/passwd", "gopher://exemplo.com/",
            "javascript:alert(1)", "data:text/html,oi"})
    void rejectsOtherSchemes(String url) {
        assertThatThrownBy(() -> guard().validate(url)).isInstanceOf(TargetRejectedException.class);
    }

    @Test
    void rejectsFtpWithSchemeReason() {
        assertRejected("ftp://exemplo.com/", RejectionReason.UNSUPPORTED_SCHEME);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "exemplo.com", "/relative/path", "http://exem plo.com/", "http://"})
    void rejectsMalformedUrls(String url) {
        assertThatThrownBy(() -> guard().validate(url)).isInstanceOf(TargetRejectedException.class);
    }

    @Test
    void rejectsTooLongUrl() {
        assertRejected("https://exemplo.com/" + "a".repeat(TargetGuard.MAX_URL_LENGTH),
                RejectionReason.INVALID_URL);
    }

    @Test
    void rejectsCredentialsInUrl() {
        assertRejected("https://user:pass@exemplo.com/", RejectionReason.CREDENTIALS_NOT_ALLOWED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://exemplo.com:8443/", "http://exemplo.com:8080/",
            "http://exemplo.com:22/", "https://exemplo.com:5432/"})
    void rejectsPortsOtherThan80And443(String url) {
        assertRejected(url, RejectionReason.PORT_NOT_ALLOWED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1/", "http://8.8.8.8/", "http://[::1]/",
            "http://[2606:4700::1111]/", "http://2130706433/", "http://0x7f.0.0.1/", "http://017700000001/"})
    void rejectsIpLiterals(String url) {
        assertRejected(url, RejectionReason.IP_LITERAL_NOT_ALLOWED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost/", "http://intranet/", "http://exemplo.123/",
            "http://-exemplo.com/", "http://exemplo-.com/"})
    void rejectsInvalidOrSingleLabelHosts(String url) {
        assertRejected(url, RejectionReason.INVALID_HOST);
    }

    @Test
    void rejectsUnresolvableHost() {
        assertRejected("https://nao-existe.exemplo.org/", RejectionReason.UNRESOLVABLE_HOST);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
            "127.0.0.1", "127.255.255.254",              // loopback
            "10.0.0.1", "10.255.255.255",                // 10/8
            "172.16.0.1", "172.31.255.255",              // 172.16/12
            "192.168.0.1", "192.168.255.255",            // 192.168/16
            "169.254.169.254", "169.254.0.1",            // link-local / cloud metadata
            "100.64.0.1", "100.127.255.255",             // CGNAT
            "224.0.0.1", "239.255.255.255",              // multicast
            "0.0.0.0", "0.1.2.3",                        // 0/8
            "255.255.255.255", "240.0.0.1",              // reserved / broadcast
            "192.0.0.8", "198.18.0.1",                   // IETF / benchmarking
            "::1", "::",                                 // IPv6 loopback / unspecified
            "fc00::1", "fd12:3456:789a::1",              // fc00::/7
            "fe80::1", "febf::1",                        // fe80::/10
            "ff02::1",                                   // IPv6 multicast
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", // IPv4-mapped
            "::10.0.0.1",                                // IPv4-compatible
            "64:ff9b::a00:1",                            // NAT64 -> 10.0.0.1
            "2002:a9fe:a9fe::1",                         // 6to4 -> 169.254.169.254
            "64:ff9b:1::a9fe:a9fe",                      // local-use NAT64 -> 169.254.169.254
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",      // Teredo
            "2001:db8::1", "100::1",                     // documentation / discard
            "192.0.2.1", "198.51.100.7", "203.0.113.9", "192.88.99.1" // documentation / 6to4 relay
    })
    void rejectsHostResolvingToBlockedAddress(String ip) {
        dns.with("interno.exemplo.com", ip);
        assertRejected("https://interno.exemplo.com/", RejectionReason.BLOCKED_ADDRESS);
    }

    @ParameterizedTest
    @ValueSource(strings = {"172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1",
            "169.253.255.255", "11.0.0.1", "2606:4700::1111", "::ffff:8.8.8.8",
            "2001:4860:4860::8888", "64:ff9b:2::1", "101::1", "192.0.3.1"})
    void acceptsPublicAddressesNextToBlockedRanges(String ip) {
        dns.with("borda.exemplo.com", ip);
        assertThat(guard().validate("https://borda.exemplo.com/").host()).isEqualTo("borda.exemplo.com");
    }

    @Test
    void rejectsWhenAnyResolvedAddressIsBlocked() {
        dns.with("misto.exemplo.com", PUBLIC_V4, "10.0.0.7", PUBLIC_V6);
        assertRejected("https://misto.exemplo.com/", RejectionReason.BLOCKED_ADDRESS);
    }

    @Test
    void validatesRedirectsResolvedAgainstCurrentUrl() {
        TargetGuard guard = guard();
        ValidatedTarget current = guard.validate("http://exemplo.com/a/b");

        assertThat(guard.validateRedirect(current, "https://www.exemplo.com/").uri())
                .hasToString("https://www.exemplo.com/");
        assertThat(guard.validateRedirect(current, "/login").uri())
                .hasToString("http://exemplo.com/login");
        assertThat(guard.validateRedirect(current, "c?x=1").uri())
                .hasToString("http://exemplo.com/a/c?x=1");
    }

    @Test
    void rejectsRedirectToInternalHost() {
        dns.with("interno.exemplo.com", "169.254.169.254");
        TargetGuard guard = guard();
        ValidatedTarget current = guard.validate("https://exemplo.com/");

        assertThatThrownBy(() -> guard.validateRedirect(current, "//interno.exemplo.com/latest/meta-data"))
                .isInstanceOfSatisfying(TargetRejectedException.class,
                        e -> assertThat(e.reason()).isEqualTo(RejectionReason.BLOCKED_ADDRESS));
        assertThatThrownBy(() -> guard.validateRedirect(current, "http://127.0.0.1/"))
                .isInstanceOfSatisfying(TargetRejectedException.class,
                        e -> assertThat(e.reason()).isEqualTo(RejectionReason.IP_LITERAL_NOT_ALLOWED));
        assertThatThrownBy(() -> guard.validateRedirect(current, "file:///etc/passwd"))
                .isInstanceOfSatisfying(TargetRejectedException.class,
                        e -> assertThat(e.reason()).isEqualTo(RejectionReason.UNSUPPORTED_SCHEME));
        assertThatThrownBy(() -> guard.validateRedirect(current, "https://exemplo.com:8443/"))
                .isInstanceOfSatisfying(TargetRejectedException.class,
                        e -> assertThat(e.reason()).isEqualTo(RejectionReason.PORT_NOT_ALLOWED));
    }

    @Test
    void testAllowlistIsRefusedOutsideTestProfile() {
        var props = new ScannerProperties(List.of("localhost:3000"));
        assertThatThrownBy(() -> new TargetGuard(dns, props, new MockEnvironment()))
                .isInstanceOf(IllegalStateException.class);

        var prod = new MockEnvironment();
        prod.setActiveProfiles("api", "worker");
        assertThatThrownBy(() -> new TargetGuard(dns, props, prod))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void testAllowlistOnlyOpensTheExactHostAndPortInTestProfile() {
        dns.with("localhost", "127.0.0.1");
        var env = new MockEnvironment();
        env.setActiveProfiles("test");
        var guard = new TargetGuard(dns, new ScannerProperties(List.of("localhost:3000")), env);

        assertThat(guard.validate("http://localhost:3000/").uri()).hasToString("http://localhost:3000/");
        assertThatThrownBy(() -> guard.validate("http://localhost:3001/"))
                .isInstanceOf(TargetRejectedException.class);
        assertThatThrownBy(() -> guard.validate("http://localhost/"))
                .isInstanceOf(TargetRejectedException.class);
    }
}
