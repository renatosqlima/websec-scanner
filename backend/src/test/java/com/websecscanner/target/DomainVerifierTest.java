package com.websecscanner.target;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.config.ScannerProperties;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.email.TxtLookup;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.HostResolver;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class DomainVerifierTest {

    static final String TOKEN = "tok_abc123";

    private final HostResolver resolver = host -> switch (host) {
        case "exemplo.com", "www.exemplo.com", "outro.com" -> List.of(InetAddress.getByName("93.184.215.14"));
        case "interno.exemplo.com" -> List.of(InetAddress.getByName("10.0.0.5"));
        default -> throw new UnknownHostException(host);
    };
    private final TargetGuard guard = new TargetGuard(resolver, new ScannerProperties(List.of()), new MockEnvironment());

    /** Answers every GET with the given status/body, as if served from `finalUrl`. */
    private GuardedHttpClient http(String finalUrl, int status, String body) {
        return new GuardedHttpClient(guard) {
            @Override
            public GuardedResponse get(ValidatedTarget target) throws IOException {
                URI uri = URI.create(finalUrl);
                ValidatedTarget end = new ValidatedTarget(uri, uri.getHost(), 443, target.addresses());
                return new GuardedResponse(end, List.of(), status, HttpHeaders.of(Map.of(), (a, b) -> true),
                        body.getBytes(StandardCharsets.UTF_8), false);
            }
        };
    }

    private DomainVerifier verifier(TxtLookup dns, GuardedHttpClient http) {
        return new DomainVerifier(dns, guard, http);
    }

    private final GuardedHttpClient unused = http("https://exemplo.com/", 500, "");

    @Test
    void dnsRecordMustMatchTheExactHostAndToken() {
        TxtLookup dns = name -> name.equals("_websec-verify.exemplo.com")
                ? List.of("outra-coisa", " websec-verify=" + TOKEN + " ")
                : List.of();
        DomainVerifier v = verifier(dns, unused);

        assertThat(v.verify("exemplo.com", TOKEN, VerificationMethod.DNS_TXT)).isEqualTo(DomainVerifier.Outcome.VERIFIED);
        assertThat(v.verify("www.exemplo.com", TOKEN, VerificationMethod.DNS_TXT))
                .isEqualTo(DomainVerifier.Outcome.DNS_RECORD_NOT_FOUND);
        assertThat(v.verify("exemplo.com", "outro-token", VerificationMethod.DNS_TXT))
                .isEqualTo(DomainVerifier.Outcome.DNS_RECORD_NOT_FOUND);
    }

    @Test
    void dnsFailureIsNotVerified() {
        TxtLookup failing = name -> {
            throw new ScannerException("SERVFAIL");
        };
        assertThat(verifier(failing, unused).verify("exemplo.com", TOKEN, VerificationMethod.DNS_TXT))
                .isEqualTo(DomainVerifier.Outcome.DNS_RECORD_NOT_FOUND);
    }

    @Test
    void wellKnownFileWithTheToken() {
        var v = verifier(name -> List.of(), http("https://exemplo.com/.well-known/websec-verify.txt", 200, TOKEN + "\n"));
        assertThat(v.verify("exemplo.com", TOKEN, VerificationMethod.WELL_KNOWN_FILE))
                .isEqualTo(DomainVerifier.Outcome.VERIFIED);
    }

    @Test
    void wellKnownFileFailures() {
        TxtLookup none = name -> List.of();
        assertThat(verifier(none, http("https://exemplo.com/.well-known/websec-verify.txt", 404, ""))
                .verify("exemplo.com", TOKEN, VerificationMethod.WELL_KNOWN_FILE))
                .isEqualTo(DomainVerifier.Outcome.FILE_NOT_FOUND);
        assertThat(verifier(none, http("https://exemplo.com/.well-known/websec-verify.txt", 200, "<html>" + TOKEN + "x</html>"))
                .verify("exemplo.com", TOKEN, VerificationMethod.WELL_KNOWN_FILE))
                .isEqualTo(DomainVerifier.Outcome.FILE_WRONG_CONTENT);
        // A redirect to another host (or to http) proves nothing about this host.
        assertThat(verifier(none, http("https://outro.com/.well-known/websec-verify.txt", 200, TOKEN))
                .verify("exemplo.com", TOKEN, VerificationMethod.WELL_KNOWN_FILE))
                .isEqualTo(DomainVerifier.Outcome.FILE_REDIRECTED_AWAY);
        assertThat(verifier(none, http("http://exemplo.com/.well-known/websec-verify.txt", 200, TOKEN))
                .verify("exemplo.com", TOKEN, VerificationMethod.WELL_KNOWN_FILE))
                .isEqualTo(DomainVerifier.Outcome.FILE_REDIRECTED_AWAY);
    }

    @Test
    void neverFetchesInternalHosts() {
        var v = verifier(name -> List.of(), http("https://interno.exemplo.com/.well-known/websec-verify.txt", 200, TOKEN));
        assertThat(v.verify("interno.exemplo.com", TOKEN, VerificationMethod.WELL_KNOWN_FILE))
                .isEqualTo(DomainVerifier.Outcome.UNREACHABLE);
    }

    @Test
    void tokensAreRandomAndUrlSafe() {
        String a = Target.newToken();
        assertThat(a).matches("[A-Za-z0-9_-]{43}").isNotEqualTo(Target.newToken());
    }
}
