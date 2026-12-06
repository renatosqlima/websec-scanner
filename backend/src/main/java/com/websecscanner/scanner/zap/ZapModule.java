package com.websecscanner.scanner.zap;

import static com.websecscanner.scanner.zap.ZapClient.params;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import com.websecscanner.scanner.access.ScanCredentials;
import com.websecscanner.scanner.access.SessionLogin;
import com.websecscanner.scanner.access.SessionLogin.Session;
import com.websecscanner.security.GuardedHttpClient;
import com.websecscanner.security.GuardedResponse;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Application tests (injection, XSS, path traversal...) with ZAP, active scans only. Each scan gets
 * a ZAP context that includes only the target's origin, so the spiders and the active scan stay on
 * that host. The traditional spider and the AJAX spider (for single-page apps) explore for a few
 * minutes, then a conservative policy runs: low attack strength, two threads, a delay between
 * requests, and no rules that can take a site down, write stored data or need callbacks.
 * Everything ZAP did for the scan is removed from ZAP at the end.
 *
 * <p>In an authenticated scan, the worker logs test account A in (as the access-control module
 * does) and a ZAP replacer rule adds A's session header to the requests of the traditional spider,
 * the active scan and the seeded pages, only on the target's origin. The AJAX spider's browser
 * stays logged out, so it never clicks through the account. URLs that look like logout, deletion
 * or password/e-mail changes are excluded from the context, the spider and the active scan, and the
 * spider does not submit POST forms. The session never goes to the database or the log, ZAP gets
 * it by POST, and the rule is removed at the end (and any left over, before each scan).
 *
 * <p>When the site publishes an OpenAPI/Swagger document at a usual path (fetched by the worker
 * through the guarded client, same origin only), its GET, POST, PUT and PATCH operations become
 * sample requests in ZAP before the spiders run, so the active scan also attacks API endpoints no
 * link points to. DELETE operations and risky URLs are left out.
 */
@Component
@Profile("worker")
@ConditionalOnProperty(name = "scanner.modules.zap.enabled", havingValue = "true", matchIfMissing = true)
public class ZapModule implements ScannerModule {

    private static final Logger log = LoggerFactory.getLogger(ZapModule.class);

    static final String POLICY = "websec-conservative";
    /**
     * Disabled in the policy: DoS-like (buffer overflow, format string, billion laughs), memory reads
     * (Heartbleed), heavy time-based SQL injection, rules that store data in the app (persistent
     * XSS), out-of-band callbacks (Log4Shell), cloud metadata requests, fuzzers and alpha/beta rules.
     */
    static final List<String> DISABLED_RULES = List.of("30001", "30002", "40044", "20015", "10104", "40019",
            "40020", "40021", "40022", "40027", "90037", "50000", "90034", "40014", "40016", "40017", "90024",
            "40043", "100043", "90026", "90029");
    static final Duration SPIDER_TIME = Duration.ofMinutes(2);
    static final Duration AJAX_SPIDER_TIME = Duration.ofMinutes(2);
    static final Duration ACTIVE_SCAN_TIME = Duration.ofMinutes(10);
    static final Duration POLL = Duration.ofSeconds(5);
    static final int MAX_ALERTS = 5000;
    static final int MAX_SEED_PAGES = 20;
    static final String RULE_PREFIX = "websec-session-";
    /** ZAP request initiators that carry the session: active scanner, spider, API accessUrl. */
    static final String AUTH_INITIATORS = "2,3,6";
    /** Paths and parameters an authenticated scan never touches: they end the session or change the account. */
    static final String RISKY_WORDS = "log-?out|sign-?out|log-?off|sair|delete|remove|destroy|excluir|apagar"
            + "|deactivate|desativar|unsubscribe|password|passwd|senha|reset|change-?email|alterar-?email";

    static final Duration OPENAPI_BUDGET = Duration.ofMinutes(2);

    private final ZapClient zap;
    private final GuardedHttpClient http;
    private final TargetGuard guard;
    private final boolean ajaxSpider;
    private final int delayMs;

    public ZapModule(ZapClient zap, GuardedHttpClient http, TargetGuard guard,
            @Value("${scanner.modules.zap.ajax-spider:true}") boolean ajaxSpider,
            @Value("${scanner.modules.zap.delay-ms:100}") int delayMs) {
        this.zap = zap;
        this.http = http;
        this.guard = guard;
        this.ajaxSpider = ajaxSpider;
        this.delayMs = delayMs;
    }

    @Override
    public String id() {
        return "zap";
    }

    @Override
    public Set<ScanType> supportedTypes() {
        return Set.of(ScanType.ACTIVE);
    }

    @Override
    public List<ModuleFinding> scan(ScanContext ctx) throws ScannerException {
        String origin = ZapAlertParser.origin(ctx.target().uri());
        String url = ctx.target().uri().toString();
        String contextName = "websec-" + ctx.scanId();
        Optional<Session> session = session(ctx);
        List<String> rules = new ArrayList<>();
        try {
            removeLeftoverRules();
            String contextId = zap.action("context", "newContext", params("contextName", contextName))
                    .path("contextId").asString();
            zap.action("context", "includeInContext", params("contextName", contextName, "regex", scopeRegex(origin)));
            configure(session.isPresent());
            if (session.isPresent()) {
                String risky = riskyRegex(origin);
                zap.action("context", "excludeFromContext", params("contextName", contextName, "regex", risky));
                zap.action("spider", "excludeFromScan", params("regex", risky));
                zap.action("ascan", "excludeFromScan", params("regex", risky));
                int n = 0;
                for (Map.Entry<String, String> header : session.get().headers().entrySet()) {
                    String description = RULE_PREFIX + ctx.scanId() + "-" + n++;
                    rules.add(description);
                    zap.action("replacer", "addRule", params("description", description, "enabled", "true",
                            "matchType", "REQ_HEADER", "matchRegex", "false", "matchString", header.getKey(),
                            "replacement", header.getValue(), "initiators", AUTH_INITIATORS, "url", scopeRegex(origin)));
                }
                // A's own pages, which a spider rarely finds in a single-page app.
                for (String page : seedPages(ctx, origin)) {
                    zap.action("core", "accessUrl", params("url", page, "followRedirects", "false"));
                }
            }

            seedOpenApi(origin);

            String spiderId = zap.action("spider", "scan", params("url", url, "maxChildren", "50", "recurse", "true",
                    "contextName", contextName, "subtreeOnly", "false")).path("scan").asString();
            await(() -> intValue(zap.view("spider", "status", params("scanId", spiderId)), "status") >= 100,
                    SPIDER_TIME.plusSeconds(30),
                    () -> zap.action("spider", "stop", params("scanId", spiderId)));

            if (ajaxSpider) {
                zap.action("ajaxSpider", "scan", params("url", url, "inScope", "false",
                        "contextName", contextName, "subtreeOnly", "false"));
                await(() -> "stopped".equals(zap.view("ajaxSpider", "status", params()).path("status").asString()),
                        AJAX_SPIDER_TIME.plusSeconds(30),
                        () -> zap.action("ajaxSpider", "stop", params()));
            }

            String scanId = zap.action("ascan", "scan", params("url", url, "recurse", "true", "inScopeOnly", "false",
                    "scanPolicyName", POLICY, "contextId", contextId)).path("scan").asString();
            await(() -> intValue(zap.view("ascan", "status", params("scanId", scanId)), "status") >= 100,
                    ACTIVE_SCAN_TIME.plusMinutes(1),
                    () -> zap.action("ascan", "stop", params("scanId", scanId)));

            List<ModuleFinding> findings = ZapAlertParser.parse(alerts(origin), origin);
            return session.map(s -> redact(findings, s)).orElse(findings);
        } finally {
            cleanUp(contextName, origin, rules);
        }
    }

    /**
     * Account A's session, or empty: a scan without credentials, or a login that failed (the
     * access-control module reports that failure; ZAP still runs logged out).
     */
    private Optional<Session> session(ScanContext ctx) throws ScannerException {
        if (ctx.auth() == null || ctx.auth().credentials() == null) {
            return Optional.empty();
        }
        ScanCredentials creds = ctx.auth().credentials();
        try {
            ValidatedTarget login = SessionLogin.sameHost(guard, ctx.target(), creds.loginUrl());
            return Optional.of(new SessionLogin(http).login(login, creds, creds.accountA(), "A"));
        } catch (ScannerException | TargetRejectedException | IOException e) {
            log.warn("ZAP runs without login: {}", e.getClass().getSimpleName());
            return Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Interrupted", e);
        }
    }

    private List<String> seedPages(ScanContext ctx, String origin) {
        Pattern risky = Pattern.compile(riskyRegex(origin));
        List<String> pages = new ArrayList<>();
        for (String url : ctx.auth().credentials().urls().stream().limit(MAX_SEED_PAGES).toList()) {
            try {
                String page = SessionLogin.sameHost(guard, ctx.target(), url).uri().toString();
                if (!risky.matcher(page).matches()) {
                    pages.add(page);
                }
            } catch (ScannerException | TargetRejectedException e) {
                // the access-control module reports URLs off the scan's host
            }
        }
        return pages;
    }

    /** Sends the sample requests of the site's OpenAPI document to ZAP, if there is one. */
    private void seedOpenApi(String origin) throws ScannerException {
        Instant deadline = Instant.now().plus(OPENAPI_BUDGET);
        Optional<JsonNode> spec = findSpec(origin, deadline);
        if (spec.isEmpty()) {
            return;
        }
        List<OpenApiSeeds.Seed> seeds = OpenApiSeeds.from(spec.get(), origin, Pattern.compile(riskyRegex(origin)));
        log.info("OpenAPI document found: {} sample requests", seeds.size());
        for (OpenApiSeeds.Seed seed : seeds) {
            if (Instant.now().isAfter(deadline)) {
                return;
            }
            try {
                zap.action("core", "sendRequest", params("request", seed.raw(), "followRedirects", "false"));
            } catch (ScannerException e) {
                // One request ZAP could not send does not stop the scan.
            }
        }
    }

    private Optional<JsonNode> findSpec(String origin, Instant deadline) throws ScannerException {
        for (String path : OpenApiSeeds.SPEC_PATHS) {
            if (Instant.now().isAfter(deadline)) {
                break;
            }
            try {
                GuardedResponse response = http.exchange(guard.validate(origin + path), "GET",
                        Map.of("Accept", "application/json, application/yaml;q=0.9, */*;q=0.5"), null);
                if (response.statusCode() == 200) {
                    Optional<JsonNode> spec = OpenApiSeeds.parse(response.body());
                    if (spec.isPresent()) {
                        return spec;
                    }
                }
            } catch (IOException | TargetRejectedException e) {
                // try the next path
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ScannerException("Interrupted", e);
            }
        }
        return Optional.empty();
    }

    /** URLs of the origin whose path or query has a risky word. */
    static String riskyRegex(String origin) {
        return Pattern.quote(origin) + "[/?#](?i:.*(?:" + RISKY_WORDS + ").*)";
    }

    /**
     * An alert's evidence is a piece of a request or response: if it ever holds A's session (a
     * token echoed by the site), it is masked before the finding is saved.
     */
    static List<ModuleFinding> redact(List<ModuleFinding> findings, Session session) {
        List<String> secrets = new ArrayList<>();
        session.headers().forEach((name, value) -> {
            if (name.equalsIgnoreCase("Authorization")) {
                secrets.add(value.replaceFirst("(?i)^Bearer\\s+", ""));
            } else {
                for (String pair : value.split(";")) {
                    String cookieValue = pair.contains("=") ? pair.substring(pair.indexOf('=') + 1).strip() : "";
                    if (cookieValue.length() >= 8) {
                        secrets.add(cookieValue);
                    }
                }
            }
        });
        return findings.stream().map(f -> {
            Map<String, Object> evidence = new LinkedHashMap<>();
            f.evidence().forEach((key, value) -> {
                if (value instanceof String text) {
                    for (String secret : secrets) {
                        text = text.replace(secret, "[sessão da conta A]");
                    }
                    evidence.put(key, text);
                } else {
                    evidence.put(key, value);
                }
            });
            return new ModuleFinding(f.checkId(), f.severity(), evidence, f.fingerprintKey());
        }).toList();
    }

    /** Session rules a crashed worker may have left in ZAP. */
    private void removeLeftoverRules() throws ScannerException {
        for (JsonNode rule : zap.view("replacer", "rules", params()).path("rules")) {
            String description = rule.path("description").asString("");
            if (description.startsWith(RULE_PREFIX)) {
                zap.action("replacer", "removeRule", params("description", description));
            }
        }
    }

    /** The origin itself and anything under it; nothing else (other ports, other hosts, lookalikes). */
    static String scopeRegex(String origin) {
        return Pattern.quote(origin) + "([/?#].*)?";
    }

    /**
     * ZAP options are global. The worker runs one scan at a time (prefetch 1) with its own ZAP, so
     * setting them before each scan is enough.
     */
    private void configure(boolean authenticated) throws ScannerException {
        zap.action("spider", "clearExcludedFromScan", params());
        zap.action("ascan", "clearExcludedFromScan", params());
        // Logged in, the spider only follows links: a form could change the test account.
        zap.action("spider", "setOptionPostForm", params("Boolean", String.valueOf(!authenticated)));
        zap.action("spider", "setOptionMaxDuration", params("Integer", String.valueOf(SPIDER_TIME.toMinutes())));
        zap.action("spider", "setOptionMaxDepth", params("Integer", "5"));
        zap.action("spider", "setOptionThreadCount", params("Integer", "2"));
        zap.action("ajaxSpider", "setOptionMaxDuration", params("Integer", String.valueOf(AJAX_SPIDER_TIME.toMinutes())));
        zap.action("ajaxSpider", "setOptionNumberOfBrowsers", params("Integer", "1"));
        zap.action("ajaxSpider", "setOptionBrowserId", params("String", "firefox-headless"));
        zap.action("ajaxSpider", "setOptionMaxCrawlDepth", params("Integer", "5"));
        zap.action("ascan", "setOptionThreadPerHost", params("Integer", "2"));
        zap.action("ascan", "setOptionDelayInMs", params("Integer", String.valueOf(delayMs)));
        zap.action("ascan", "setOptionMaxScanDurationInMins", params("Integer", String.valueOf(ACTIVE_SCAN_TIME.toMinutes())));
        zap.action("ascan", "setOptionMaxRuleDurationInMins", params("Integer", "2"));

        boolean exists = false;
        for (JsonNode name : zap.view("ascan", "scanPolicyNames", params()).path("scanPolicyNames")) {
            exists |= POLICY.equals(name.asString());
        }
        if (!exists) {
            zap.action("ascan", "addScanPolicy",
                    params("scanPolicyName", POLICY, "alertThreshold", "MEDIUM", "attackStrength", "LOW"));
        }
        zap.action("ascan", "disableScanners", params("ids", String.join(",", DISABLED_RULES), "scanPolicyName", POLICY));
    }

    private JsonNode alerts(String origin) throws ScannerException {
        return zap.view("core", "alerts", params("baseurl", origin, "start", "0", "count", String.valueOf(MAX_ALERTS)))
                .path("alerts");
    }

    private void cleanUp(String contextName, String origin, List<String> rules) {
        // When the scan timed out the thread is interrupted: clear the flag so these calls still go
        // out, and set it again at the end.
        boolean interrupted = Thread.interrupted();
        try {
            zap.action("spider", "stopAllScans", params());
            zap.action("ajaxSpider", "stop", params());
            zap.action("ascan", "stopAllScans", params());
        } catch (ScannerException e) {
            log.warn("Could not stop ZAP scans: {}", e.getClass().getSimpleName());
        }
        for (String description : rules) {
            try {
                zap.action("replacer", "removeRule", params("description", description));
            } catch (ScannerException e) {
                log.warn("Could not remove ZAP session rule: {}", e.getClass().getSimpleName());
            }
        }
        try {
            zap.action("spider", "clearExcludedFromScan", params());
            zap.action("ascan", "clearExcludedFromScan", params());
        } catch (ScannerException e) {
            log.warn("Could not clear ZAP exclusions: {}", e.getClass().getSimpleName());
        }
        cleanUpData(contextName, origin);
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private void cleanUpData(String contextName, String origin) {
        try {
            zap.action("context", "removeContext", params("contextName", contextName));
        } catch (ScannerException e) {
            log.warn("Could not remove ZAP context: {}", e.getClass().getSimpleName());
        }
        try {
            // Drops the site's history and alerts, so the next scan of the same host starts clean.
            zap.action("core", "deleteSiteNode", params("url", origin));
        } catch (ScannerException e) {
            log.warn("Could not clear ZAP site data: {}", e.getClass().getSimpleName());
        }
    }

    @FunctionalInterface
    interface Check {
        boolean done() throws ScannerException;
    }

    @FunctionalInterface
    interface Stop {
        void stop() throws ScannerException;
    }

    /** Polls until done; past the deadline, stops the step and goes on with what it found. */
    private static void await(Check check, Duration max, Stop stop) throws ScannerException {
        Instant deadline = Instant.now().plus(max);
        while (!check.done()) {
            if (Instant.now().isAfter(deadline)) {
                stop.stop();
                return;
            }
            try {
                Thread.sleep(POLL);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt(); // cleanUp stops every ZAP scan
                throw new ScannerException("Interrupted", e);
            }
        }
    }

    private static int intValue(JsonNode node, String field) {
        try {
            return Integer.parseInt(node.path(field).asString("0"));
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
