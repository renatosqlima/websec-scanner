package com.websecscanner.scanner;

import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/** {@link TargetPage} backed by the {@link GuardedHttpClient}; each request is made at most once. */
public final class HttpTargetPage implements TargetPage {

    private final GuardedHttpClient client;
    private final TargetGuard guard;
    private final ValidatedTarget target;
    private GuardedResponse main;
    private ScannerException mainError;
    private Optional<GuardedResponse> httpVariant;
    private List<PageScript> scripts;

    /** Time to download all external scripts of a page. */
    static final Duration DOWNLOAD_BUDGET = Duration.ofMinutes(2);

    public HttpTargetPage(GuardedHttpClient client, TargetGuard guard, ValidatedTarget target) {
        this.client = client;
        this.guard = guard;
        this.target = target;
    }

    @Override
    public synchronized GuardedResponse main() throws ScannerException {
        if (main == null && mainError == null) {
            try {
                main = client.get(target);
            } catch (IOException | TargetRejectedException e) {
                mainError = new ScannerException("Could not load the target page", e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ScannerException("Interrupted", e);
            }
        }
        if (mainError != null) {
            throw mainError;
        }
        return main;
    }

    @Override
    public synchronized Optional<GuardedResponse> httpVariant() {
        if (httpVariant == null) {
            try {
                httpVariant = Optional.of(client.get(guard.validate("http://" + target.host() + "/")));
            } catch (IOException | TargetRejectedException e) {
                httpVariant = Optional.empty();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return Optional.empty();
            }
        }
        return httpVariant;
    }

    @Override
    public synchronized List<PageScript> scripts() throws ScannerException {
        if (scripts == null) {
            scripts = loadScripts(main());
        }
        return scripts;
    }

    private List<PageScript> loadScripts(GuardedResponse page) throws ScannerException {
        String type = page.headers().firstValue("content-type").orElse("text/html");
        if (!type.toLowerCase(Locale.ROOT).contains("html")) {
            return List.of();
        }
        ScriptExtractor.Scripts found = ScriptExtractor.extract(
                new String(page.body(), StandardCharsets.UTF_8), page.target().uri());
        List<PageScript> result = new ArrayList<>();
        Instant deadline = Instant.now().plus(DOWNLOAD_BUDGET);
        for (URI uri : found.external()) {
            if (Instant.now().isAfter(deadline)) {
                break;
            }
            String content = download(uri);
            if (content != null) {
                result.add(new PageScript(uri, content));
            }
        }
        found.inline().forEach(body -> result.add(new PageScript(null, body)));
        return List.copyOf(result);
    }

    /** Null when the script cannot be loaded or its URL is not allowed. */
    private String download(URI uri) throws ScannerException {
        try {
            GuardedResponse response = client.get(guard.validate(uri.toString()));
            return response.statusCode() == 200 && response.body().length > 0
                    ? new String(response.body(), StandardCharsets.UTF_8) : null;
        } catch (TargetRejectedException | IOException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }
}
