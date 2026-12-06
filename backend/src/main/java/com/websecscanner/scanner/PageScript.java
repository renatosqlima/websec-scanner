package com.websecscanner.scanner;

import java.net.URI;

/**
 * A script the target page loads, as a browser would get it.
 *
 * @param uri where it was downloaded from; null for a script inline in the page
 * @param content the script text (at most the GuardedHttpClient body limit)
 */
public record PageScript(URI uri, String content) {

    public boolean inline() {
        return uri == null;
    }

    /** For evidence: the script URL, or the page URL for an inline script. */
    public String source(URI page) {
        return inline() ? page + " (script inline)" : uri.toString();
    }
}
