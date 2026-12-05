package com.websecscanner.security;

import com.websecscanner.config.ScannerProperties;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * SSRF guard. Every scan target, and every redirect a scan follows, must pass through here, in the
 * api and again in the worker.
 *
 * <p>Accepts only http/https on ports 80/443, with a DNS name (no IP literals, no credentials).
 * Resolves the host and rejects it if <em>any</em> address is internal or reserved (see
 * {@link BlockedAddresses}).
 *
 * <p>The only exception is {@code scanner.test-allowlist}, which is refused outside the
 * {@code test} profile.
 */
@Component
public class TargetGuard {

    static final int MAX_URL_LENGTH = 2048;

    private static final Set<Integer> ALLOWED_PORTS = Set.of(80, 443);
    private static final Pattern LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern NUMERIC_HOST =
            Pattern.compile("(0x[0-9a-f]*|[0-9]+)(\\.(0x[0-9a-f]*|[0-9]+))*\\.?");

    private final HostResolver resolver;
    private final Set<String> testAllowlist;

    public TargetGuard(HostResolver resolver, ScannerProperties properties, Environment environment) {
        this.resolver = resolver;
        this.testAllowlist = properties.testAllowlist().stream()
                .map(entry -> entry.strip().toLowerCase(Locale.ROOT))
                .filter(entry -> !entry.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        if (!testAllowlist.isEmpty() && !environment.acceptsProfiles(Profiles.of("test"))) {
            throw new IllegalStateException(
                    "scanner.test-allowlist is only allowed with the 'test' profile");
        }
    }

    /** Validates a URL typed by the user. */
    public ValidatedTarget validate(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank() || rawUrl.length() > MAX_URL_LENGTH) {
            throw new TargetRejectedException(RejectionReason.INVALID_URL);
        }
        return validate(parse(rawUrl.strip()));
    }

    /** Validates the target of a redirect ({@code Location} header) received from {@code current}. */
    public ValidatedTarget validateRedirect(ValidatedTarget current, String location) {
        if (location == null || location.isBlank() || location.length() > MAX_URL_LENGTH) {
            throw new TargetRejectedException(RejectionReason.INVALID_URL);
        }
        URI next;
        try {
            next = current.uri().resolve(parse(location.strip()));
        } catch (IllegalArgumentException e) {
            throw new TargetRejectedException(RejectionReason.INVALID_URL);
        }
        return validate(next);
    }

    private ValidatedTarget validate(URI uri) {
        if (!uri.isAbsolute() || uri.isOpaque()) {
            throw new TargetRejectedException(RejectionReason.INVALID_URL);
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new TargetRejectedException(RejectionReason.UNSUPPORTED_SCHEME);
        }
        if (uri.getRawUserInfo() != null) {
            throw new TargetRejectedException(RejectionReason.CREDENTIALS_NOT_ALLOWED);
        }
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            // java.net.URI leaves the host null for odd forms such as "0x7f.0.0.1".
            String authority = uri.getRawAuthority() == null ? "" : uri.getRawAuthority();
            String rawHost = authority.replaceFirst(":\\d*$", "").toLowerCase(Locale.ROOT);
            throw new TargetRejectedException(NUMERIC_HOST.matcher(rawHost).matches()
                    ? RejectionReason.IP_LITERAL_NOT_ALLOWED
                    : RejectionReason.INVALID_HOST);
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        int defaultPort = scheme.equals("https") ? 443 : 80;
        int port = uri.getPort() == -1 ? defaultPort : uri.getPort();

        boolean allowlisted = isAllowlisted(host, port, defaultPort);
        if (!allowlisted) {
            checkHostSyntax(host);
            if (!ALLOWED_PORTS.contains(port)) {
                throw new TargetRejectedException(RejectionReason.PORT_NOT_ALLOWED);
            }
        }

        List<InetAddress> addresses = resolve(host);
        if (!allowlisted && addresses.stream().anyMatch(BlockedAddresses::isBlocked)) {
            throw new TargetRejectedException(RejectionReason.BLOCKED_ADDRESS);
        }
        return new ValidatedTarget(normalize(uri, scheme, host, port, defaultPort), host, port, addresses);
    }

    private boolean isAllowlisted(String host, int port, int defaultPort) {
        if (testAllowlist.isEmpty()) {
            return false;
        }
        return testAllowlist.contains(host + ":" + port)
                || (port == defaultPort && testAllowlist.contains(host));
    }

    private static void checkHostSyntax(String host) {
        if (host.startsWith("[") || host.contains(":") || NUMERIC_HOST.matcher(host).matches()) {
            throw new TargetRejectedException(RejectionReason.IP_LITERAL_NOT_ALLOWED);
        }
        if (host.length() > 253) {
            throw new TargetRejectedException(RejectionReason.INVALID_HOST);
        }
        String[] labels = host.split("\\.", -1);
        if (labels.length < 2) { // single-label names (localhost, intranet hosts) are internal
            throw new TargetRejectedException(RejectionReason.INVALID_HOST);
        }
        for (String label : labels) {
            if (!LABEL.matcher(label).matches()) {
                throw new TargetRejectedException(RejectionReason.INVALID_HOST);
            }
        }
        if (labels[labels.length - 1].chars().noneMatch(Character::isLetter)) {
            throw new TargetRejectedException(RejectionReason.INVALID_HOST);
        }
    }

    private List<InetAddress> resolve(String host) {
        try {
            List<InetAddress> addresses = resolver.resolve(host);
            if (addresses == null || addresses.isEmpty()) {
                throw new TargetRejectedException(RejectionReason.UNRESOLVABLE_HOST);
            }
            return addresses;
        } catch (UnknownHostException e) {
            throw new TargetRejectedException(RejectionReason.UNRESOLVABLE_HOST);
        }
    }

    private static URI parse(String value) {
        try {
            return new URI(value);
        } catch (URISyntaxException e) {
            throw new TargetRejectedException(RejectionReason.INVALID_URL);
        }
    }

    private static URI normalize(URI uri, String scheme, String host, int port, int defaultPort) {
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        StringBuilder sb = new StringBuilder(scheme).append("://").append(host);
        if (port != defaultPort) {
            sb.append(':').append(port);
        }
        sb.append(path);
        if (uri.getRawQuery() != null) {
            sb.append('?').append(uri.getRawQuery());
        }
        return URI.create(sb.toString());
    }
}
