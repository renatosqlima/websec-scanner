package com.websecscanner.scanner.lighthouse;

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
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Lighthouse (performance, accessibility, best practices, SEO) through the PageSpeed Insights API:
 * Google's servers load the public page in their own browser, so no browser runs in the worker and
 * nothing here fetches the page's resources (which could point anywhere, internal addresses
 * included). Mobile profile, texts in pt-BR. The key goes in the {@code X-Goog-Api-Key} header;
 * without {@code PAGESPEED_API_KEY} the module is not created.
 */
@Component
@Profile("worker")
@ConditionalOnExpression("${scanner.modules.lighthouse.enabled:true} and '${scanner.pagespeed.api-key:}' != ''")
public class PageSpeedModule implements ScannerModule {

    /** A PageSpeed run usually takes 15 to 60 seconds. */
    static final Duration TIMEOUT = Duration.ofSeconds(120);

    private final String apiKey;
    private final URI endpoint;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public PageSpeedModule(@Value("${scanner.pagespeed.api-key}") String apiKey,
            @Value("${scanner.pagespeed.endpoint:https://www.googleapis.com/pagespeedonline/v5/runPagespeed}") URI endpoint) {
        this.apiKey = apiKey;
        this.endpoint = endpoint;
    }

    @Override
    public boolean contactsTarget() {
        return false; // only DNS or a Google API, never the site
    }

    @Override
    public String id() {
        return "lighthouse";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.PASSIVE, ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        HttpRequest request = HttpRequest.newBuilder(requestUri(ctx.target().uri()))
                .timeout(TIMEOUT)
                .header("X-Goog-Api-Key", apiKey)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new ScannerException("PageSpeed Insights indisponível", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Consulta ao PageSpeed Insights interrompida", e);
        }
        if (response.statusCode() != 200) {
            // 400: Google could not load the page; 429: quota. The body is not logged.
            throw new ScannerException("PageSpeed Insights respondeu HTTP " + response.statusCode());
        }
        return LighthouseParser.parse(response.body());
    }

    URI requestUri(URI target) {
        StringBuilder query = new StringBuilder("url=").append(URLEncoder.encode(target.toString(), StandardCharsets.UTF_8));
        for (String category : List.of("PERFORMANCE", "ACCESSIBILITY", "BEST_PRACTICES", "SEO")) {
            query.append("&category=").append(category);
        }
        query.append("&strategy=MOBILE&locale=en");
        return URI.create(endpoint + "?" + query);
    }
}
