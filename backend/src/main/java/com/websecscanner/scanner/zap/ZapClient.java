package com.websecscanner.scanner.zap;

import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Minimal client for ZAP's JSON API ({@code /JSON/<component>/<view|action>/<name>/}). ZAP is an
 * internal service on {@code scan-net}; requests to scan targets are made by ZAP, not by this client.
 * The API key goes in a header and is never logged.
 */
@Component
@Profile("worker")
public class ZapClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(60);
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    private final URI baseUrl;
    private final String apiKey;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public ZapClient(@Value("${scanner.zap.url}") String baseUrl, @Value("${scanner.zap.api-key:}") String apiKey) {
        this.baseUrl = URI.create(baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
        this.apiKey = apiKey;
    }

    public boolean configured() {
        return !apiKey.isBlank();
    }

    public JsonNode view(String component, String name, Map<String, String> params) throws ScannerException {
        return call(component, "view", name, params);
    }

    public JsonNode action(String component, String name, Map<String, String> params) throws ScannerException {
        return call(component, "action", name, params);
    }

    public static Map<String, String> params(String... keyValues) {
        Map<String, String> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            map.put(keyValues[i], keyValues[i + 1]);
        }
        return map;
    }

    private JsonNode call(String component, String type, String name, Map<String, String> params)
            throws ScannerException {
        if (!configured()) {
            throw new ScannerException("ZAP_API_KEY is not set");
        }
        String query = params.entrySet().stream()
                .map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(Collectors.joining("&"));
        // POST, so parameters (a test account's session, in an authenticated scan) never sit in a URL.
        URI uri = baseUrl.resolve("JSON/" + component + "/" + type + "/" + name + "/");
        HttpRequest request = HttpRequest.newBuilder(uri).timeout(TIMEOUT).header("X-ZAP-API-Key", apiKey)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(query)).build();
        try {
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                // Not the body: it may echo the target URL or parameters.
                throw new ScannerException("ZAP API " + component + "/" + name + " returned " + response.statusCode());
            }
            return MAPPER.readTree(response.body());
        } catch (IOException | JacksonException e) {
            throw new ScannerException("ZAP API " + component + "/" + name + " failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
