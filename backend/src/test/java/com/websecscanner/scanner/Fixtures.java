package com.websecscanner.scanner;

import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Loads real HTTP responses saved with {@code curl -D -} (cookie values redacted). */
public final class Fixtures {

    public record RawResponse(int status, HttpHeaders headers) {
    }

    private Fixtures() {
    }

    public static RawResponse load(String path) {
        try (InputStream in = Fixtures.class.getResourceAsStream("/fixtures/" + path)) {
            if (in == null) {
                throw new IllegalArgumentException("fixture not found: " + path);
            }
            List<String> lines = new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().toList();
            int status = Integer.parseInt(lines.getFirst().split("\\s+")[1]);
            Map<String, List<String>> map = new LinkedHashMap<>();
            for (String line : lines.subList(1, lines.size())) {
                int colon = line.indexOf(':');
                if (colon <= 0) {
                    continue;
                }
                map.computeIfAbsent(line.substring(0, colon).trim(), k -> new ArrayList<>())
                        .add(line.substring(colon + 1).trim());
            }
            return new RawResponse(status, HttpHeaders.of(map, (a, b) -> true));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static HttpHeaders headers(String... nameValuePairs) {
        Map<String, List<String>> map = new LinkedHashMap<>();
        for (int i = 0; i < nameValuePairs.length; i += 2) {
            map.computeIfAbsent(nameValuePairs[i], k -> new ArrayList<>()).add(nameValuePairs[i + 1]);
        }
        return HttpHeaders.of(map, (a, b) -> true);
    }

    public static GuardedResponse response(String url, int status, HttpHeaders headers) {
        return response(url, status, headers, "");
    }

    public static GuardedResponse response(String url, int status, HttpHeaders headers, String body) {
        URI uri = URI.create(url);
        return new GuardedResponse(new ValidatedTarget(uri, uri.getHost(), uri.getPort() == -1 ? 443 : uri.getPort(),
                List.of()), List.of(), status, headers, body.getBytes(java.nio.charset.StandardCharsets.UTF_8), false);
    }

    /** A {@link TargetPage} that serves canned responses. */
    public static TargetPage page(GuardedResponse main, GuardedResponse httpVariant) {
        return page(main, httpVariant, java.util.List.of());
    }

    /** A {@link TargetPage} with canned responses and scripts. */
    public static TargetPage page(GuardedResponse main, GuardedResponse httpVariant,
            java.util.List<PageScript> scripts) {
        return new TargetPage() {
            @Override
            public java.util.List<PageScript> scripts() {
                return scripts;
            }

            @Override
            public GuardedResponse main() {
                return main;
            }

            @Override
            public Optional<GuardedResponse> httpVariant() {
                return Optional.ofNullable(httpVariant);
            }
        };
    }
}
