package com.websecscanner.auth;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

/**
 * The OAuth2 clients that have credentials. Unlike Spring's in-memory repository it may be empty,
 * so the app starts (and anonymous scans work) before any OAuth app is created.
 */
public class OAuthClients implements ClientRegistrationRepository, Iterable<ClientRegistration> {

    private final Map<String, ClientRegistration> registrations = new LinkedHashMap<>();

    public OAuthClients(AuthProperties properties) {
        if (properties.github().configured()) {
            add(CommonOAuth2Provider.GITHUB.getBuilder(AuthProvider.GITHUB.registrationId())
                    .clientId(properties.github().clientId())
                    .clientSecret(properties.github().clientSecret())
                    .scope("read:user", "user:email")
                    .build());
        }
        if (properties.google().configured()) {
            add(CommonOAuth2Provider.GOOGLE.getBuilder(AuthProvider.GOOGLE.registrationId())
                    .clientId(properties.google().clientId())
                    .clientSecret(properties.google().clientSecret())
                    .scope("openid", "profile", "email")
                    .build());
        }
    }

    private void add(ClientRegistration registration) {
        registrations.put(registration.getRegistrationId(), registration);
    }

    @Override
    public ClientRegistration findByRegistrationId(String registrationId) {
        return registrations.get(registrationId);
    }

    @Override
    public Iterator<ClientRegistration> iterator() {
        return registrations.values().iterator();
    }

    public List<AuthProvider> providers() {
        return registrations.keySet().stream()
                .map(id -> AuthProvider.fromRegistrationId(id).orElseThrow())
                .toList();
    }
}
