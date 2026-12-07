package com.websecscanner.scanner.subdomains;

import com.websecscanner.i18n.I18n;
import com.websecscanner.scanner.ScannerException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Certificate Transparency search through SSLMate's Cert Spotter API: names that appeared in
 * certificates of the domain. Only SSLMate is contacted. Without {@code CERTSPOTTER_API_KEY} the
 * free quota is small, so only the first page (100 certificates) is read; with a key, up to 5.
 * crt.sh was the first choice but answers 502 too often to be relied on.
 */
@Component
@Profile("worker")
public class CertSpotterClient {

    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static final int MAX_BODY_BYTES = 5 * 1024 * 1024;
    static final String RATE_LIMITED = I18n.code("module.error.ct.rateLimited");
    private static final Pattern NEXT = Pattern.compile("<([^>]+)>;\\s*rel=\"next\"");

    private final String apiKey;
    private final URI endpoint;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public CertSpotterClient(@Value("${scanner.subdomains.certspotter-api-key:}") String apiKey,
            @Value("${scanner.subdomains.endpoint:https://api.certspotter.com/v1/issuances}") URI endpoint) {
        this.apiKey = apiKey == null ? "" : apiKey.strip();
        this.endpoint = endpoint;
    }

    public Set<String> names(String domain) throws ScannerException, InterruptedException {
        Set<String> names = new TreeSet<>();
        URI next = URI.create(endpoint + "?domain=" + URLEncoder.encode(domain, StandardCharsets.UTF_8)
                + "&include_subdomains=true&expand=dns_names");
        int pages = apiKey.isEmpty() ? 1 : 5;
        for (int page = 0; page < pages && next != null; page++) {
            HttpRequest.Builder request = HttpRequest.newBuilder(next).timeout(TIMEOUT)
                    .header("Accept", "application/json").GET();
            if (!apiKey.isEmpty()) {
                request.header("Authorization", "Bearer " + apiKey);
            }
            HttpResponse<InputStream> response;
            try {
                response = http.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
            } catch (IOException e) {
                throw new ScannerException("Cert Spotter unavailable", e);
            }
            String body;
            try (InputStream in = response.body()) {
                body = new String(in.readNBytes(MAX_BODY_BYTES), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new ScannerException("Cert Spotter unavailable", e);
            }
            if (response.statusCode() == 429) {
                if (page > 0) {
                    break; // keep what the first pages gave
                }
                throw ScannerException.forUser(RATE_LIMITED);
            }
            if (response.statusCode() != 200) {
                throw new ScannerException("Cert Spotter answered HTTP " + response.statusCode());
            }
            names.addAll(CertSpotterParser.names(body, domain));
            next = response.headers().firstValue("Link").map(this::nextPage).orElse(null);
        }
        return names;
    }

    /** Only follow pages on the same API host. */
    URI nextPage(String link) {
        Matcher m = NEXT.matcher(link);
        if (!m.find()) {
            return null;
        }
        URI uri = URI.create(m.group(1));
        return endpoint.getHost().equals(uri.getHost()) && "https".equals(uri.getScheme()) ? uri : null;
    }
}
