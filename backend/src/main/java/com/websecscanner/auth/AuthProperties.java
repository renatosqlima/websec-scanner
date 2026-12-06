package com.websecscanner.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * OAuth2 apps. A provider without client id and secret is simply not offered on the login screen.
 *
 */
@ConfigurationProperties("auth")
public record AuthProperties(Client github, Client google) {

    public record Client(String clientId, String clientSecret) {

        public boolean configured() {
            return clientId != null && !clientId.isBlank() && clientSecret != null && !clientSecret.isBlank();
        }

        @Override
        public String toString() {
            return "Client[clientId=" + clientId + "]";
        }
    }

    public AuthProperties {
        github = github == null ? new Client(null, null) : github;
        google = google == null ? new Client(null, null) : google;
    }
}
