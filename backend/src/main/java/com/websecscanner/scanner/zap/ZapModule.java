package com.websecscanner.scanner.zap;

import static com.websecscanner.scanner.zap.ZapClient.params;

import com.websecscanner.scan.ScanType;
import com.websecscanner.scanner.ModuleFinding;
import com.websecscanner.scanner.ScanContext;
import com.websecscanner.scanner.ScannerException;
import com.websecscanner.scanner.ScannerModule;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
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

    private final ZapClient zap;
    private final boolean ajaxSpider;
    private final int delayMs;

    public ZapModule(ZapClient zap,
            @Value("${scanner.modules.zap.ajax-spider:true}") boolean ajaxSpider,
            @Value("${scanner.modules.zap.delay-ms:100}") int delayMs) {
        this.zap = zap;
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
        try {
            String contextId = zap.action("context", "newContext", params("contextName", contextName))
                    .path("contextId").asString();
            zap.action("context", "includeInContext", params("contextName", contextName, "regex", scopeRegex(origin)));
            configure();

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

            return ZapAlertParser.parse(alerts(origin), origin);
        } finally {
            cleanUp(contextName, origin);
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
    private void configure() throws ScannerException {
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

    private void cleanUp(String contextName, String origin) {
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
            zap.action("core", "deleteSiteNode", params("url", origin + "/"));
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
