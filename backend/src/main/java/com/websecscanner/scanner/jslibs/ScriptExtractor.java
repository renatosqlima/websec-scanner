package com.websecscanner.scanner.jslibs;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/** Finds the scripts a page loads: external {@code <script src>} URLs and inline script bodies. */
public final class ScriptExtractor {

    static final int MAX_EXTERNAL = 30;
    static final int MAX_INLINE = 20;
    static final int MIN_INLINE_CHARS = 200; // short snippets never carry a library banner

    public record Scripts(List<URI> external, List<String> inline) {
    }

    private ScriptExtractor() {
    }

    public static Scripts extract(String html, URI pageUri) {
        Document doc = Jsoup.parse(html, pageUri.toString());
        Set<URI> external = new LinkedHashSet<>();
        List<String> inline = new ArrayList<>();
        for (Element script : doc.select("script")) {
            if (!isJavaScript(script.attr("type"))) {
                continue;
            }
            if (script.hasAttr("src")) {
                String abs = script.absUrl("src");
                toHttpUri(abs).ifPresent(uri -> {
                    if (external.size() < MAX_EXTERNAL) {
                        external.add(uri);
                    }
                });
            } else if (inline.size() < MAX_INLINE) {
                String body = script.data();
                if (body.length() >= MIN_INLINE_CHARS) {
                    inline.add(body);
                }
            }
        }
        return new Scripts(List.copyOf(external), List.copyOf(inline));
    }

    /** Classic and module scripts; JSON, templates and other data blocks are skipped. */
    static boolean isJavaScript(String type) {
        String t = type.trim().toLowerCase(Locale.ROOT);
        return t.isEmpty() || t.equals("module") || t.contains("javascript") || t.contains("ecmascript");
    }

    private static Optional<URI> toHttpUri(String value) {
        int hash = value.indexOf('#'); // the fragment is never sent to the server
        String withoutFragment = hash < 0 ? value : value.substring(0, hash);
        try {
            URI uri = new URI(withoutFragment);
            String scheme = uri.getScheme();
            boolean http = "http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme);
            return http && uri.getHost() != null ? Optional.of(uri) : Optional.empty();
        } catch (URISyntaxException e) {
            return Optional.empty();
        }
    }
}
