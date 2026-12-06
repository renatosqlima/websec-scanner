package com.websecscanner.scanner.cors;

import com.websecscanner.finding.Severity;
import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Whether a response trusts the Origin we sent. Each probe is a GET with one Origin; the answer's
 * {@code Access-Control-Allow-Origin} must echo it exactly to count, and with
 * {@code Access-Control-Allow-Credentials: true} another site can read the visitor's logged-in data.
 */
public final class CorsAnalyzer {

    public static final String ANY_ORIGIN_CREDENTIALS = "cors.any-origin-credentials";
    public static final String NULL_ORIGIN_CREDENTIALS = "cors.null-origin-credentials";
    public static final String INSECURE_ORIGIN_CREDENTIALS = "cors.insecure-origin-credentials";
    public static final String ANY_ORIGIN = "cors.any-origin";
    /** Reserved name (RFC 2606): never a real site. */
    static final String ATTACKER = "https://websec-cors.example";

    /** What a probe sends, and which finding a trusting answer becomes. */
    public enum Probe {
        ARBITRARY, SUFFIX, NULL, INSECURE_SCHEME;

        /** The Origin header for a target host, or empty when the probe does not apply. */
        Optional<String> origin(String scheme, String host) {
            return switch (this) {
                case ARBITRARY -> Optional.of(ATTACKER);
                // a check like origin.startsWith("https://loja.com") also trusts this one
                case SUFFIX -> Optional.of(scheme + "://" + host + ".websec-cors.example");
                case NULL -> Optional.of("null");
                case INSECURE_SCHEME -> "https".equals(scheme) ? Optional.of("http://" + host) : Optional.empty();
            };
        }
    }

    public record Result(String checkId, Severity severity) {
    }

    private CorsAnalyzer() {
    }

    public static List<Probe> probes() {
        return new ArrayList<>(List.of(Probe.values()));
    }

    public static Optional<Result> evaluate(Probe probe, String sentOrigin, HttpHeaders headers) {
        String allowed = headers.firstValue("Access-Control-Allow-Origin").orElse("").strip();
        if (!allowed.equals(sentOrigin)) {
            return Optional.empty(); // "*" or another origin: the browser does not let it read with cookies
        }
        boolean credentials = headers.firstValue("Access-Control-Allow-Credentials").orElse("")
                .strip().toLowerCase(Locale.ROOT).equals("true");
        return switch (probe) {
            case ARBITRARY, SUFFIX -> Optional.of(credentials
                    ? new Result(ANY_ORIGIN_CREDENTIALS, Severity.HIGH)
                    : new Result(ANY_ORIGIN, Severity.LOW));
            case NULL -> credentials ? Optional.of(new Result(NULL_ORIGIN_CREDENTIALS, Severity.HIGH)) : Optional.empty();
            case INSECURE_SCHEME -> credentials
                    ? Optional.of(new Result(INSECURE_ORIGIN_CREDENTIALS, Severity.MEDIUM)) : Optional.empty();
        };
    }
}
