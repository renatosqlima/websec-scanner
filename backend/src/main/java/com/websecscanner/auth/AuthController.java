package com.websecscanner.auth;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Tag(name = "auth")
@Profile("api")
public class AuthController {

    public record LoginProvider(
            @Schema(requiredMode = RequiredMode.REQUIRED) String id,
            @Schema(requiredMode = RequiredMode.REQUIRED) String name,
            @Schema(requiredMode = RequiredMode.REQUIRED, description = "Abrir com navegação normal (não fetch)")
            String loginUrl) {
    }

    public record CurrentUserResponse(
            @Schema(requiredMode = RequiredMode.REQUIRED) UUID id,
            @Schema(requiredMode = RequiredMode.REQUIRED) String provider,
            String name,
            String email) {
    }

    private final OAuthClients clients;
    private final UserAccounts accounts;

    public AuthController(OAuthClients clients, UserAccounts accounts) {
        this.clients = clients;
        this.accounts = accounts;
    }

    @GetMapping(path = "/api/auth/providers", produces = "application/json")
    @Operation(operationId = "getLoginProviders", summary = "Provedores de login configurados")
    public List<LoginProvider> providers() {
        return clients.providers().stream()
                .map(p -> new LoginProvider(p.registrationId(), p.label(), "/oauth2/authorization/" + p.registrationId()))
                .toList();
    }

    /** 204 when nobody is logged in, so the frontend can ask without causing an error. */
    @GetMapping(path = "/api/me", produces = "application/json")
    @Operation(operationId = "getCurrentUser", summary = "Usuário logado (204 se ninguém estiver logado)")
    public ResponseEntity<CurrentUserResponse> me(Authentication authentication) {
        return accounts.current(authentication)
                .map(u -> ResponseEntity.ok(new CurrentUserResponse(u.getId(), u.getProvider().label(), u.getName(), u.getEmail())))
                .orElseGet(() -> ResponseEntity.noContent().build());
    }
}
