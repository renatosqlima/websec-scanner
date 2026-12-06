package com.websecscanner.scanner.access;

import com.websecscanner.finding.Severity;
import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Access control with two test accounts (authenticated scan). Logs in as A and as B with the
 * credentials the user gave for this scan only, then reads each page of A as A, without login and
 * as B, with GET only and without following redirects, so the sessions never leave the target. A
 * page that another visitor reads with the same content as A is a broken access control finding.
 * The credentials and the session cookies or tokens live only in this method's memory; evidence holds
 * statuses, sizes and similarity, never the bodies.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.access-control.enabled", havingValue = "true", matchIfMissing = true)
public class AccessControlModule implements ScannerModule {

    public static final String UNAUTHENTICATED = "access-control.unauthenticated";
    public static final String OTHER_ACCOUNT = "access-control.other-account";
    static final int MAX_URLS = 20;
    static final Duration BUDGET = Duration.ofMinutes(5);
    static final long PAUSE_MILLIS = 100;
    private static final JsonMapper JSON = JsonMapper.builder().build();
    static final Map<String, Severity> JWT_SEVERITY = Map.of(
            JwtAnalyzer.UNSIGNED, Severity.CRITICAL,
            JwtAnalyzer.WEAK_SECRET, Severity.CRITICAL,
            JwtAnalyzer.SENSITIVE_CLAIMS, Severity.MEDIUM,
            JwtAnalyzer.LONG_LIVED, Severity.LOW);

    private final GuardedHttpClient http;
    private final TargetGuard guard;

    public AccessControlModule(GuardedHttpClient http, TargetGuard guard) {
        this.http = http;
        this.guard = guard;
    }

    @Override
    public String id() {
        return "access-control";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.ACTIVE);
    }

    @Override
    public boolean appliesTo(ScanContext ctx) {
        return ctx.auth() != null;
    }

    /** Request headers that carry a session: a cookie header or a bearer token. */
    private record Session(Map<String, String> headers) {
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        AuthContext auth = ctx.auth();
        if (auth.problem() != null) {
            throw ScannerException.forUser(auth.problem());
        }
        ScanCredentials creds = auth.credentials();
        Instant deadline = Instant.now().plus(BUDGET);
        try {
            ValidatedTarget login = sameHost(ctx, creds.loginUrl());
            Session a = login(login, creds, creds.accountA(), "A");
            Session b = login(login, creds, creds.accountB(), "B");
            Session anonymous = new Session(Map.of());

            List<ModuleFinding> findings = new ArrayList<>();
            Optional<JwtAnalyzer.Jwt> jwt = JwtAnalyzer.find(a.headers().values());
            jwt.ifPresent(token -> JwtAnalyzer.inspect(token).forEach(issue -> findings.add(
                    new ModuleFinding(issue.checkId(), JWT_SEVERITY.get(issue.checkId()), issue.evidence(), issue.checkId()))));
            // A page that A reads and an anonymous visitor does not: where an unsigned token is tried.
            ValidatedTarget privatePage = null;
            AccessControlAnalyzer.Response privateAsA = null;
            int readable = 0;
            for (String url : creds.urls().stream().limit(MAX_URLS).toList()) {
                if (Instant.now().isAfter(deadline)) {
                    break;
                }
                ValidatedTarget page = sameHost(ctx, url);
                AccessControlAnalyzer.Response asA = read(page, a);
                if (!AccessControlAnalyzer.ownerCanRead(asA)) {
                    continue;
                }
                readable++;
                Optional<AccessControlAnalyzer.Leak> open = AccessControlAnalyzer.compare(asA, read(page, anonymous));
                if (open.isPresent()) {
                    findings.add(finding(UNAUTHENTICATED, page, open.get()));
                    continue; // B reading it too is the same problem
                }
                if (privatePage == null) {
                    privatePage = page;
                    privateAsA = asA;
                }
                AccessControlAnalyzer.compare(asA, read(page, b))
                        .ifPresent(leak -> findings.add(finding(OTHER_ACCOUNT, page, leak)));
            }
            if (jwt.isPresent() && privatePage != null && !JwtAnalyzer.findingsContain(findings, JwtAnalyzer.UNSIGNED)) {
                noneAccepted(a, jwt.get(), privatePage, privateAsA).ifPresent(findings::add);
            }
            if (readable == 0) {
                throw ScannerException.forUser("A conta A não conseguiu abrir nenhuma das páginas informadas "
                        + "(nenhuma respondeu 2xx com conteúdo). Confira as URLs e o login.");
            }
            return findings;
        } catch (TargetRejectedException e) {
            throw ScannerException.forUser("Uma das URLs do scan autenticado foi recusada pela proteção de alvos.");
        } catch (IOException e) {
            throw new ScannerException("Access-control request failed", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    /**
     * Sends A's own claims once more with {@code alg: none} and no signature. A site that answers with
     * A's page did not check the signature: anyone can forge a token for any user.
     */
    private Optional<ModuleFinding> noneAccepted(Session a, JwtAnalyzer.Jwt jwt, ValidatedTarget page,
            AccessControlAnalyzer.Response asA) throws IOException, InterruptedException {
        String forged = JwtAnalyzer.unsignedCopy(jwt);
        Map<String, String> headers = new LinkedHashMap<>();
        a.headers().forEach((name, value) -> headers.put(name, value.replace(jwt.raw(), forged)));
        Optional<AccessControlAnalyzer.Leak> accepted = AccessControlAnalyzer.compare(asA, read(page, new Session(headers)));
        return accepted.map(leak -> {
            Map<String, Object> evidence = new LinkedHashMap<>();
            evidence.put("url", page.uri().toString());
            evidence.put("originalAlg", jwt.alg());
            evidence.put("unsignedTokenStatus", leak.otherStatus());
            evidence.put("similarity", leak.similarity());
            return new ModuleFinding(JwtAnalyzer.NONE_ACCEPTED, Severity.CRITICAL, evidence, JwtAnalyzer.NONE_ACCEPTED);
        });
    }

    private ValidatedTarget sameHost(ScanContext ctx, String url) throws ScannerException {
        ValidatedTarget target = guard.validate(url);
        if (!target.host().equals(ctx.target().host()) || target.port() != ctx.target().port()) {
            throw ScannerException.forUser("Todas as URLs do scan autenticado precisam ser do mesmo host do scan.");
        }
        return target;
    }

    private Session login(ValidatedTarget url, ScanCredentials creds, ScanCredentials.Account account, String label)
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

    private AccessControlAnalyzer.Response read(ValidatedTarget page, Session session)
            throws IOException, InterruptedException {
        Map<String, String> headers = new LinkedHashMap<>(session.headers());
        headers.put("Accept", "application/json, text/html;q=0.9, */*;q=0.5");
        GuardedResponse response = http.exchange(page, "GET", headers, null);
        pause();
        return new AccessControlAnalyzer.Response(response.statusCode(), response.body());
    }

    private static ModuleFinding finding(String checkId, ValidatedTarget page, AccessControlAnalyzer.Leak leak) {
        String path = page.uri().getRawPath() + (page.uri().getRawQuery() == null ? "" : "?" + page.uri().getRawQuery());
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("url", page.uri().toString());
        evidence.put("accountAStatus", leak.ownerStatus());
        evidence.put(UNAUTHENTICATED.equals(checkId) ? "noLoginStatus" : "accountBStatus", leak.otherStatus());
        evidence.put("accountABytes", leak.ownerBytes());
        evidence.put(UNAUTHENTICATED.equals(checkId) ? "noLoginBytes" : "accountBBytes", leak.otherBytes());
        evidence.put("similarity", leak.similarity());
        return new ModuleFinding(checkId, Severity.HIGH, evidence, path);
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

    private static void pause() throws InterruptedException {
        Thread.sleep(PAUSE_MILLIS);
    }
}
