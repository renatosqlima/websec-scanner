package com.websecscanner.security.turnstile;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Calls the siteverify API. Fixed Cloudflare URL (not a user target, so it does not go through the
 * GuardedHttpClient). Neither the token nor the secret is logged.
 */
@Component
@Profile("api")
public class CloudflareTurnstileVerifier implements TurnstileVerifier {

    static final URI SITEVERIFY = URI.create("https://challenges.cloudflare.com/turnstile/v0/siteverify");
    static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    private final TurnstileProperties properties;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public CloudflareTurnstileVerifier(TurnstileProperties properties) {
        this.properties = properties;
    }

    @Override
    public boolean verify(String token, String remoteIp) {
        String form = "secret=" + encode(properties.secretKey()) + "&response=" + encode(token)
                + (remoteIp == null ? "" : "&remoteip=" + encode(remoteIp));
        HttpRequest request = HttpRequest.newBuilder(SITEVERIFY)
                .timeout(TIMEOUT)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new TurnstileUnavailableException(new IOException("siteverify HTTP " + response.statusCode()));
            }
            return parse(response.body());
        } catch (IOException | JacksonException e) {
            throw new TurnstileUnavailableException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TurnstileUnavailableException(e);
        }
    }

    static boolean parse(String body) {
        JsonNode root = MAPPER.readTree(body);
        return root != null && root.path("success").asBoolean(false);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
