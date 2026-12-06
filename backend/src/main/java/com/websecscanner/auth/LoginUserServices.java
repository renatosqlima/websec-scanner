package com.websecscanner.auth;

import java.util.Map;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;

/** Wraps Spring's user services to store the user right after the provider confirms the login. */
public final class LoginUserServices {

    private LoginUserServices() {
    }

    /** GitHub (plain OAuth2). The principal name is the numeric "id" attribute. */
    public static OAuth2UserService<OAuth2UserRequest, OAuth2User> oauth2(UserAccounts accounts) {
        DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();
        return request -> {
            OAuth2User user = delegate.loadUser(request);
            AuthProvider provider = provider(request.getClientRegistration().getRegistrationId());
            Map<String, Object> attrs = user.getAttributes();
            String name = firstNonBlank(attrs.get("name"), attrs.get("login"));
            accounts.upsert(provider, user.getName(), string(attrs.get("email")), name);
            return user;
        };
    }

    /** Google (OIDC). The principal name is "sub". Unverified emails are not stored. */
    public static OAuth2UserService<OidcUserRequest, OidcUser> oidc(UserAccounts accounts) {
        OidcUserService delegate = new OidcUserService();
        return request -> {
            OidcUser user = delegate.loadUser(request);
            AuthProvider provider = provider(request.getClientRegistration().getRegistrationId());
            String email = Boolean.TRUE.equals(user.getEmailVerified()) ? user.getEmail() : null;
            accounts.upsert(provider, user.getName(), email, user.getFullName());
            return user;
        };
    }

    private static AuthProvider provider(String registrationId) {
        return AuthProvider.fromRegistrationId(registrationId)
                .orElseThrow(() -> new OAuth2AuthenticationException(new OAuth2Error("unknown_provider")));
    }

    private static String string(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static String firstNonBlank(Object a, Object b) {
        String first = string(a);
        return first != null ? first : string(b);
    }
}
