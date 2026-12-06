package com.websecscanner.scanner.access;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Decides whether another visitor (no login, or account B) got the same page as account A. Pure:
 * works only on statuses and bodies, so it is tested without a server.
 */
public final class AccessControlAnalyzer {

    /** Bodies at least this similar (token Jaccard) count as the same content. */
    public static final double SAME_CONTENT = 0.9;
    /** A's page must have some content: an empty 200 says nothing about access. */
    static final int MIN_OWNER_BYTES = 16;
    private static final Pattern TOKEN_SPLIT = Pattern.compile("[^\\p{L}\\p{N}_@.-]+");

    private AccessControlAnalyzer() {
    }

    public record Response(int status, byte[] body) {
    }

    public record Leak(int ownerStatus, int otherStatus, int ownerBytes, int otherBytes, double similarity) {
    }

    /** True when A itself can read the page: the only pages worth comparing. */
    public static boolean ownerCanRead(Response owner) {
        return isSuccess(owner.status()) && owner.body().length >= MIN_OWNER_BYTES;
    }

    /** A leak when the other visitor got a 2xx with (nearly) the same content as A. */
    public static Optional<Leak> compare(Response owner, Response other) {
        if (!ownerCanRead(owner) || !isSuccess(other.status())) {
            return Optional.empty();
        }
        double similarity = similarity(owner.body(), other.body());
        if (similarity < SAME_CONTENT) {
            return Optional.empty();
        }
        return Optional.of(new Leak(owner.status(), other.status(), owner.body().length, other.body().length,
                Math.round(similarity * 100) / 100.0));
    }

    static double similarity(byte[] a, byte[] b) {
        if (Arrays.equals(a, b)) {
            return 1.0;
        }
        Set<String> ta = tokens(a);
        Set<String> tb = tokens(b);
        if (ta.isEmpty() && tb.isEmpty()) {
            return 1.0;
        }
        Set<String> union = new HashSet<>(ta);
        union.addAll(tb);
        long common = ta.stream().filter(tb::contains).count();
        return (double) common / union.size();
    }

    private static Set<String> tokens(byte[] body) {
        Set<String> tokens = new HashSet<>();
        for (String t : TOKEN_SPLIT.split(new String(body, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT))) {
            if (!t.isEmpty()) {
                tokens.add(t);
            }
        }
        return tokens;
    }

    private static boolean isSuccess(int status) {
        return status >= 200 && status < 300;
    }
}
