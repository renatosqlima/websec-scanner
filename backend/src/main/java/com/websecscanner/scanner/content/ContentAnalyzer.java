package com.websecscanner.scanner.content;

import com.websecscanner.finding.Severity;
import com.websecscanner.scanner.ModuleFinding;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/**
 * What the page's HTML loads and where its forms send data: third-party scripts and styles without
 * Subresource Integrity, HTTP resources on an HTTPS page (mixed content) and forms that post over
 * HTTP. Pure analysis of the HTML already fetched; nothing is downloaded.
 */
public final class ContentAnalyzer {

    public static final String SCRIPT_WITHOUT_SRI = "content.script-without-sri";
    public static final String STYLE_WITHOUT_SRI = "content.style-without-sri";
    public static final String MIXED_ACTIVE = "content.mixed-active";
    public static final String MIXED_PASSIVE = "content.mixed-passive";
    public static final String FORM_INSECURE_ACTION = "content.form-insecure-action";
    public static final String PASSWORD_OVER_HTTP = "content.password-over-http";
    static final int MAX_URLS = 10;
    private static final int MAX_URL_LENGTH = 300;

    /**
     * Services whose scripts change without a new URL (tag managers, captchas, payment and social
     * widgets): they cannot use SRI, so flagging them would only be noise.
     */
    static final Set<String> SRI_EXEMPT_HOSTS = Set.of("www.googletagmanager.com", "googletagmanager.com",
            "www.google-analytics.com", "ssl.google-analytics.com", "www.google.com", "www.gstatic.com",
            "apis.google.com", "accounts.google.com", "maps.googleapis.com", "fonts.googleapis.com",
            "pagead2.googlesyndication.com", "www.googleadservices.com", "challenges.cloudflare.com",
            "static.cloudflareinsights.com", "connect.facebook.net", "js.stripe.com", "static.hotjar.com",
            "www.clarity.ms", "platform.twitter.com", "www.youtube.com", "player.vimeo.com", "sdk.mercadopago.com",
            "www.paypal.com", "js.hs-scripts.com", "snap.licdn.com");

    private ContentAnalyzer() {
    }

    /**
     * @param upgradesInsecure the page sends a CSP with {@code upgrade-insecure-requests} (header or
     *     meta), so the browser fetches its http:// resources over HTTPS
     */
    public static List<ModuleFinding> analyze(String html, URI pageUri, boolean upgradesInsecure) {
        Document doc = Jsoup.parse(html, pageUri.toString());
        String pageHost = pageUri.getHost().toLowerCase(Locale.ROOT);
        boolean https = "https".equalsIgnoreCase(pageUri.getScheme());
        boolean upgrades = upgradesInsecure || metaUpgrades(doc);
        List<ModuleFinding> findings = new ArrayList<>();

        add(findings, SCRIPT_WITHOUT_SRI, Severity.MEDIUM, withoutSri(doc.select("script[src]"), "src", pageHost));
        add(findings, STYLE_WITHOUT_SRI, Severity.LOW,
                withoutSri(doc.select("link[rel~=(?i)^stylesheet$][href]"), "href", pageHost));

        if (https && !upgrades) {
            Set<String> active = new LinkedHashSet<>();
            insecure(doc.select("script[src], iframe[src], frame[src], embed[src]"), "src", active);
            insecure(doc.select("link[rel~=(?i)^stylesheet$][href]"), "href", active);
            insecure(doc.select("object[data]"), "data", active);
            add(findings, MIXED_ACTIVE, Severity.MEDIUM, active);
            Set<String> passive = new LinkedHashSet<>();
            insecure(doc.select("img[src], audio[src], video[src], source[src], track[src]"), "src", passive);
            insecure(doc.select("video[poster]"), "poster", passive);
            add(findings, MIXED_PASSIVE, Severity.LOW, passive);
        }

        Set<String> insecureActions = new LinkedHashSet<>();
        boolean passwordForm = false;
        for (Element form : doc.select("form")) {
            boolean password = !form.select("input[type=password]").isEmpty();
            String action = form.hasAttr("action") ? form.absUrl("action") : pageUri.toString();
            boolean httpAction = action.toLowerCase(Locale.ROOT).startsWith("http://");
            if (password && (!https || httpAction)) {
                passwordForm = true;
            } else if (https && httpAction) {
                insecureActions.add(truncate(action));
            }
        }
        if (passwordForm) {
            findings.add(new ModuleFinding(PASSWORD_OVER_HTTP, Severity.HIGH,
                    Map.of("url", truncate(pageUri.toString())), "page"));
        }
        add(findings, FORM_INSECURE_ACTION, Severity.MEDIUM, insecureActions);
        return findings;
    }

    /** Absolute http(s) URLs of third-party elements that have no integrity attribute. */
    private static Set<String> withoutSri(List<Element> elements, String attr, String pageHost) {
        Set<String> urls = new LinkedHashSet<>();
        for (Element element : elements) {
            String url = element.absUrl(attr);
            URI uri = uri(url);
            if (uri == null || uri.getHost() == null || !uri.getScheme().toLowerCase(Locale.ROOT).startsWith("http")) {
                continue;
            }
            String host = uri.getHost().toLowerCase(Locale.ROOT);
            if (!element.attr("integrity").isBlank() || !thirdParty(host, pageHost) || SRI_EXEMPT_HOSTS.contains(host)) {
                continue;
            }
            urls.add(truncate(url));
        }
        return urls;
    }

    /** Another site: not the page's host, its www-less base or a subdomain of that base. */
    static boolean thirdParty(String host, String pageHost) {
        String base = pageHost.startsWith("www.") ? pageHost.substring(4) : pageHost;
        return !(host.equals(base) || host.endsWith("." + base));
    }

    private static void insecure(List<Element> elements, String attr, Set<String> into) {
        for (Element element : elements) {
            String url = element.absUrl(attr);
            if (url.toLowerCase(Locale.ROOT).startsWith("http://")) {
                into.add(truncate(url));
            }
        }
    }

    private static boolean metaUpgrades(Document doc) {
        for (Element meta : doc.select("meta[http-equiv]")) {
            if (meta.attr("http-equiv").equalsIgnoreCase("Content-Security-Policy")
                    && meta.attr("content").toLowerCase(Locale.ROOT).contains("upgrade-insecure-requests")) {
                return true;
            }
        }
        return false;
    }

    private static void add(List<ModuleFinding> findings, String checkId, Severity severity, Set<String> urls) {
        if (urls.isEmpty()) {
            return;
        }
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("count", urls.size());
        evidence.put("urls", urls.stream().limit(MAX_URLS).toList());
        findings.add(new ModuleFinding(checkId, severity, evidence, "page"));
    }

    private static URI uri(String url) {
        try {
            return url.isEmpty() ? null : URI.create(url);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String truncate(String url) {
        return url.length() > MAX_URL_LENGTH ? url.substring(0, MAX_URL_LENGTH) + "…" : url;
    }
}
