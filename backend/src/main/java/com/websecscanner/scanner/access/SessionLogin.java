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
import java.net.URLDecoder;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Logs a test account in through the {@link GuardedHttpClient}, without following redirects, so the
 * session never leaves the target. Shared by the modules of an authenticated scan; the session lives
 * only in their memory.
 *
 * <p>Before the login POST, one GET of the login URL collects what a CSRF-protected login needs: the
 * cookies it sets, the hidden fields of the form that has the password field (sent along in a FORM
 * login) and a CSRF token from a {@code <meta>} tag or from an {@code XSRF-TOKEN}/{@code csrftoken}
 * cookie (sent as the header those frameworks read). None of it is logged or stored.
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

    /** What the login page gives a CSRF-protected login. */
    record Preflight(Map<String, String> cookies, Map<String, String> hiddenFields, Map<String, String> headers) {

        static final Preflight EMPTY = new Preflight(Map.of(), Map.of(), Map.of());

        @Override
        public String toString() {
            return "Preflight" + cookies.keySet() + hiddenFields.keySet() + headers.keySet(); // never the values
        }
    }

    public Session login(ValidatedTarget url, ScanCredentials creds, ScanCredentials.Account account, String label)
            throws IOException, InterruptedException, ScannerException {
        Preflight preflight = preflight(url, creds);
        byte[] body;
        String contentType;
        if (creds.loginType() == ScanCredentials.LoginType.JSON) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put(creds.usernameField(), account.username());
            fields.put(creds.passwordField(), account.password());
            body = JSON.writeValueAsBytes(fields);
            contentType = "application/json";
        } else {
            Map<String, String> fields = new LinkedHashMap<>(preflight.hiddenFields());
            fields.put(creds.usernameField(), account.username());
            fields.put(creds.passwordField(), account.password());
            body = fields.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                    .collect(Collectors.joining("&")).getBytes(StandardCharsets.UTF_8);
            contentType = "application/x-www-form-urlencoded";
        }
        Map<String, String> headers = new LinkedHashMap<>(preflight.headers());
        headers.put("Content-Type", contentType);
        headers.put("Accept", "application/json, text/html;q=0.9, */*;q=0.5");
        if (!preflight.cookies().isEmpty()) {
            headers.put("Cookie", join(preflight.cookies()));
        }
        GuardedResponse response = http.exchange(url, "POST", headers, body);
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
        Map<String, String> jar = cookies(response);
        if (jar.isEmpty()) {
            throw ScannerException.forUser("O login da conta " + label
                    + " não criou nenhum cookie de sessão. Se o site usa token, informe o caminho dele na resposta.");
        }
        // The login page's cookies (often the session the CSRF token is bound to), updated by the login.
        Map<String, String> session = new LinkedHashMap<>(preflight.cookies());
        session.putAll(jar);
        return new Session(Map.of("Cookie", join(session)));
    }

    /**
     * GET of the login URL. A login API that does not answer GET (405, 404...) simply gives nothing;
     * only a failure to reach the target at all is an error.
     */
    Preflight preflight(ValidatedTarget url, ScanCredentials creds) throws IOException, InterruptedException {
        GuardedResponse page = http.exchange(url, "GET", Map.of("Accept", "text/html, */*;q=0.5"), null);
        pause();
        Map<String, String> cookies = cookies(page);
        Map<String, String> hidden = new LinkedHashMap<>();
        Map<String, String> headers = new LinkedHashMap<>();
        cookies.forEach((name, value) -> {
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.equals("xsrf-token")) {
                headers.put("X-XSRF-TOKEN", decode(value)); // Angular, Spring csrf.spa(), Laravel
            } else if (lower.equals("csrftoken")) {
                headers.put("X-CSRFToken", decode(value)); // Django
            }
        });
        String type = page.headers().firstValue("content-type").orElse("").toLowerCase(Locale.ROOT);
        if (page.statusCode() / 100 == 2 && type.contains("html")) {
            Document doc = Jsoup.parse(new String(page.body(), StandardCharsets.UTF_8), url.uri().toString());
            Element form = doc.select("form:has(input[type=password])").first();
            if (form != null) {
                for (Element input : form.select("input[type=hidden][name]")) {
                    String name = input.attr("name");
                    if (!name.equals(creds.usernameField()) && !name.equals(creds.passwordField())) {
                        hidden.put(name, input.attr("value"));
                    }
                }
            }
            Element token = doc.select("meta[name~=(?i)^(csrf-token|_csrf|csrf_token)$][content]").first();
            if (token != null) {
                Element headerName = doc.select("meta[name=_csrf_header][content]").first(); // Spring
                headers.put(headerName != null ? headerName.attr("content") : "X-CSRF-Token", token.attr("content"));
            }
        }
        return new Preflight(cookies, hidden, headers);
    }

    /** name → value of each Set-Cookie, in order (a later one with the same name wins). */
    static Map<String, String> cookies(GuardedResponse response) {
        Map<String, String> jar = new LinkedHashMap<>();
        for (String header : response.headers().allValues("Set-Cookie")) {
            String pair = header.split(";", 2)[0].strip();
            int eq = pair.indexOf('=');
            if (eq > 0) {
                jar.put(pair.substring(0, eq), pair.substring(eq + 1));
            }
        }
        return jar;
    }

    private static String join(Map<String, String> cookies) {
        return cookies.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining("; "));
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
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
