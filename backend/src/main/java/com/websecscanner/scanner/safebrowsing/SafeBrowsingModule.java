package com.websecscanner.scanner.safebrowsing;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Asks Google Safe Browsing (v5 {@code urls:search}) whether the site is on its malware or phishing
 * lists. Only Google is contacted, never the site. The API key goes in the {@code X-Goog-Api-Key}
 * header, so it stays out of URLs and logs. Without {@code SAFE_BROWSING_API_KEY} the module is not
 * created and scans simply skip this check.
 */
@Component
@Profile("worker")
@ConditionalOnExpression("${scanner.modules.safe-browsing.enabled:true} and '${scanner.safe-browsing.api-key:}' != ''")
public class SafeBrowsingModule implements ScannerModule {

    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    private final URI endpoint;
    private final String apiKey;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public SafeBrowsingModule(@Value("${scanner.safe-browsing.api-key}") String apiKey,
            @Value("${scanner.safe-browsing.endpoint:https://safebrowsing.googleapis.com/v5/urls:search}") URI endpoint) {
        this.apiKey = apiKey;
        this.endpoint = endpoint;
    }

    @Override
    public boolean contactsTarget() {
        return false; // only DNS or a Google API, never the site
    }

    @Override
    public String id() {
        return "safe-browsing";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        HttpRequest request = HttpRequest.newBuilder(requestUri(urlsToCheck(ctx.target().uri())))
                .timeout(TIMEOUT)
                .header("X-Goog-Api-Key", apiKey)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new ScannerException("Safe Browsing indisponível", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Consulta ao Safe Browsing interrompida", e);
        }
        if (response.statusCode() != 200) {
            // 400/403 usually mean a missing or restricted key; the body is not logged.
            throw new ScannerException("Safe Browsing respondeu HTTP " + response.statusCode());
        }
        return SafeBrowsingParser.parse(response.body());
    }

    /** The scanned URL and the site's home page (a listed domain often shows up only there). */
    static List<String> urlsToCheck(URI target) {
        Set<String> urls = new LinkedHashSet<>();
        urls.add(target.toString());
        urls.add(target.getScheme() + "://" + target.getRawAuthority() + "/");
        return List.copyOf(urls);
    }

    URI requestUri(List<String> urls) {
        String query = urls.stream()
                .map(u -> "urls=" + URLEncoder.encode(u, StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        return URI.create(endpoint + "?" + query);
    }
}
