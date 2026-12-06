package com.websecscanner.auth;

import java.time.Clock;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Creates or updates the user on login, and finds the user behind an authenticated request. */
@Service
public class UserAccounts {

    private final AppUserRepository users;
    private final Clock clock;

    public UserAccounts(AppUserRepository users, Clock clock) {
        this.users = users;
        this.clock = clock;
    }

    @Transactional
    public AppUser upsert(AuthProvider provider, String providerId, String email, String name) {
        AppUser user = users.findByProviderAndProviderId(provider, providerId)
                .orElseGet(() -> new AppUser(provider, providerId, email, name, clock.instant()));
        user.updateProfile(email, name);
        try {
            return users.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) {
            // Two first logins at the same time: the other one created the row.
            return users.findByProviderAndProviderId(provider, providerId).orElseThrow(() -> e);
        }
    }

    /** Id of the logged-in user; 401 (through Spring Security) when there is none. */
    public UUID requireId(Authentication authentication) {
        return current(authentication)
                .map(AppUser::getId)
                .orElseThrow(() -> new AuthenticationCredentialsNotFoundException("login required"));
    }

    /**
     * The logged-in user, looked up by provider and provider id (the principal name: GitHub's
     * numeric id, Google's "sub"). Empty for anonymous requests.
     */
    @Transactional(readOnly = true)
    public Optional<AppUser> current(Authentication authentication) {
        if (!(authentication instanceof OAuth2AuthenticationToken token) || !token.isAuthenticated()) {
            return Optional.empty();
        }
        return AuthProvider.fromRegistrationId(token.getAuthorizedClientRegistrationId())
                .flatMap(provider -> users.findByProviderAndProviderId(provider, token.getName()));
    }
}
