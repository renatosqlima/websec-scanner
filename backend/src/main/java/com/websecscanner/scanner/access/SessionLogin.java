package com.websecscanner.scanner.access;

import com.websecscanner.scanner.ScannerException;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Logs a test account in, with one request through the {@link GuardedHttpClient} that does not
 * follow redirects, so the session never leaves the target. Shared by the modules of an
 * authenticated scan; the session lives only in their memory.
 */
public final class SessionLogin {

    static final long PAUSE_MILLIS = 100;
    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** Request headers that carry a session: a cookie header or a bearer token. */
    public record Session(Map<String, String> headers) {

        @Override
        public String toString() {
            return "Session" + headers.keySet(); // never the values
        }
    }

    private final GuardedHttpClient http;

    public SessionLogin(GuardedHttpClient http) {
        this.http = http;
    }

    /** A URL of the authenticated scan, accepted only on the scan's exact host and port. */
    public static ValidatedTarget sameHost(TargetGuard guard, ValidatedTarget scanTarget, String url)
            throws ScannerException, TargetRejectedException {
        ValidatedTarget target = guard.validate(url);
        if (!target.host().equals(scanTarget.host()) || target.port() != scanTarget.port()) {
            throw ScannerException.forUser("Todas as URLs do scan autenticado precisam ser do mesmo host do scan.");
        }
        return target;
    }

    public Session login(ValidatedTarget url, ScanCredentials creds, ScanCredentials.Account account, String label)
            throws IOException, InterruptedException, ScannerException {
        byte[] body;
        String contentType;
        if (creds.loginType() == ScanCredentials.LoginType.JSON) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put(creds.usernameField(), account.username());
            fields.put(creds.passwordField(), account.password());
            body = JSON.writeValueAsBytes(fields);
            contentType = "application/json";
        } else {
            body = (encode(creds.usernameField()) + "=" + encode(account.username()) + "&"
                    + encode(creds.passwordField()) + "=" + encode(account.password()))
                    .getBytes(StandardCharsets.UTF_8);
            contentType = "application/x-www-form-urlencoded";
        }
        GuardedResponse response = http.exchange(url, "POST",
                Map.of("Content-Type", contentType, "Accept", "application/json, text/html;q=0.9, */*;q=0.5"), body);
        pause();
        int status = response.statusCode();
        if (status >= 400) {
            throw ScannerException.forUser("Não foi possível entrar com a conta " + label + " (HTTP " + status + ").");
        }
        if (creds.tokenPath() != null && !creds.tokenPath().isBlank()) {
            String token = token(response.body(), creds.tokenPath());
            if (token == null) {
                throw ScannerException.forUser("O login da conta " + label + " não devolveu o token em \""
                        + creds.tokenPath() + "\".");
            }
            return new Session(Map.of("Authorization", "Bearer " + token));
        }
        String cookies = cookies(response);
        if (cookies.isEmpty()) {
            throw ScannerException.forUser("O login da conta " + label
                    + " não criou nenhum cookie de sessão. Se o site usa token, informe o caminho dele na resposta.");
        }
        return new Session(Map.of("Cookie", cookies));
    }

    /** name=value of each Set-Cookie, joined for a Cookie header. */
    static String cookies(GuardedResponse response) {
        List<String> pairs = new ArrayList<>();
        for (String header : response.headers().allValues("Set-Cookie")) {
            String pair = header.split(";", 2)[0].strip();
            if (pair.contains("=") && !pair.startsWith("=")) {
                pairs.add(pair);
            }
        }
        return String.join("; ", pairs);
    }

    /** The text at a dotted path of a JSON body, or null. */
    static String token(byte[] body, String path) {
        try {
            JsonNode node = JSON.readTree(body);
            for (String part : path.split("\\.")) {
                node = node == null ? null : node.get(part);
            }
            return node != null && node.isString() && !node.asString().isBlank() ? node.asString() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    static void pause() throws InterruptedException {
        Thread.sleep(PAUSE_MILLIS);
    }
}
