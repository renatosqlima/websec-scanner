package com.websecscanner.auth;

import java.util.Locale;
import java.util.Optional;

public enum AuthProvider {
    GITHUB("GitHub"),
    GOOGLE("Google");

    private final String label;

    AuthProvider(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    /** Spring's OAuth2 registration id ("github", "google"). */
    public String registrationId() {
        return name().toLowerCase(Locale.ROOT);
    }

    public static Optional<AuthProvider> fromRegistrationId(String id) {
        for (AuthProvider p : values()) {
            if (p.registrationId().equals(id)) {
                return Optional.of(p);
            }
        }
        return Optional.empty();
    }
}
