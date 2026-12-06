package com.websecscanner.security;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Component;

/**
 * HTTP GET for scan targets. Redirects are never followed automatically: each {@code Location} is
 * checked by {@link TargetGuard} before the next request.
 *
 * <p>Known limit: the JDK client resolves the host again when connecting, so a DNS answer that
 * changes between validation and connection (DNS rebinding) is not caught here. The network
 * isolation of the worker is the second layer for that.
 */
@Component
public class GuardedHttpClient {

    static final int MAX_REDIRECTS = 5;
    static final int MAX_BODY_BYTES = 1024 * 1024;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(20);
    private static final String USER_AGENT = "websec-scanner/0.1 (passive security check)";

    private final TargetGuard guard;
    private final HttpClient client;

    public GuardedHttpClient(TargetGuard guard) {
        this.guard = guard;
        this.client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(CONNECT_TIMEOUT)
                .build();
    }

    public GuardedResponse get(ValidatedTarget target) throws IOException, InterruptedException {
        List<URI> visited = new ArrayList<>();
        ValidatedTarget current = target;
        while (true) {
            HttpRequest.Builder builder = HttpRequest.newBuilder(current.uri());
            if ("http".equals(current.uri().getScheme())) {
                // The JDK tries an h2c upgrade on plain HTTP, which some servers never answer.
                builder.version(HttpClient.Version.HTTP_1_1);
            }
            HttpRequest request = builder
                    .GET()
                    .timeout(REQUEST_TIMEOUT)
                    .header("User-Agent", USER_AGENT)
                    .build();
            HttpResponse<InputStream> response =
                    client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            Optional<String> location = response.headers().firstValue("Location");
            if (isRedirect(response.statusCode()) && location.isPresent()) {
                response.body().close();
                if (visited.size() >= MAX_REDIRECTS) {
                    throw new TargetRejectedException(RejectionReason.TOO_MANY_REDIRECTS);
                }
                visited.add(current.uri());
                current = guard.validateRedirect(current, location.get());
                continue;
            }
            try (InputStream in = response.body()) {
                byte[] body = in.readNBytes(MAX_BODY_BYTES);
                boolean truncated = in.read() != -1;
                return new GuardedResponse(
                        current, visited, response.statusCode(), response.headers(), body, truncated);
            }
        }
    }

    /**
     * One request that never follows a redirect (the caller sees the 3xx). Used by the authenticated
     * scan, whose requests carry a session that must never leave the validated target.
     *
     * @param body null for no body
     */
    public GuardedResponse exchange(ValidatedTarget target, String method, Map<String, String> headers, byte[] body)
            throws IOException, InterruptedException {
        HttpRequest.Builder builder = HttpRequest.newBuilder(target.uri())
                .timeout(REQUEST_TIMEOUT)
                .header("User-Agent", USER_AGENT)
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofByteArray(body));
        if ("http".equals(target.uri().getScheme())) {
            builder.version(HttpClient.Version.HTTP_1_1);
        }
        headers.forEach(builder::header);
        HttpResponse<InputStream> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream in = response.body()) {
            byte[] content = in.readNBytes(MAX_BODY_BYTES);
            boolean truncated = in.read() != -1;
            return new GuardedResponse(target, List.of(), response.statusCode(), response.headers(), content, truncated);
        }
    }

    private static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }
}
