package com.websecscanner.security;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.List;

/**
 * Final response of a {@link GuardedHttpClient} request.
 *
 * @param target the validated URL that produced this response
 * @param redirects every URL visited before {@code target}, in order
 * @param body at most the configured limit; {@code truncated} tells if more was available
 */
public record GuardedResponse(
        ValidatedTarget target,
        List<URI> redirects,
        int statusCode,
        HttpHeaders headers,
        byte[] body,
        boolean truncated) {

    public GuardedResponse {
        redirects = List.copyOf(redirects);
    }
}
