package com.websecscanner.scan;

import com.websecscanner.scanner.access.ScanCredentials;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;

/**
 * Two test accounts for the access-control check of an active scan. Used only for this scan: sealed
 * into the queue message, never stored and never returned by the API.
 *
 * @param tokenPath JSON login only: dotted path of the token in the login response (e.g.
 *     {@code authentication.token}); empty means the session is in the cookies
 */
public record AuthenticationRequest(
        @Schema(requiredMode = RequiredMode.REQUIRED) @NotNull(message = "Informe o tipo de login.")
        ScanCredentials.LoginType loginType,
        @Schema(requiredMode = RequiredMode.REQUIRED)
        @NotBlank(message = "Informe a URL de login.") @Size(max = 2048, message = "A URL de login é longa demais.")
        String loginUrl,
        @Schema(requiredMode = RequiredMode.REQUIRED)
        @NotBlank(message = "Informe o nome do campo de usuário.") @Size(max = 100, message = "Nome de campo longo demais.")
        String usernameField,
        @Schema(requiredMode = RequiredMode.REQUIRED)
        @NotBlank(message = "Informe o nome do campo de senha.") @Size(max = 100, message = "Nome de campo longo demais.")
        String passwordField,
        @Size(max = 200, message = "Caminho do token longo demais.") String tokenPath,
        @Schema(requiredMode = RequiredMode.REQUIRED) @NotNull(message = "Informe a conta A.") @Valid Account accountA,
        @Schema(requiredMode = RequiredMode.REQUIRED) @NotNull(message = "Informe a conta B.") @Valid Account accountB,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Páginas da conta A (mesmo host do scan), até 20")
        @NotEmpty(message = "Informe ao menos uma página da conta A.") @Size(max = 20, message = "Informe no máximo 20 páginas.")
        List<@NotBlank(message = "URL vazia.") @Size(max = 2048, message = "Uma das URLs é longa demais.") String> urls) {

    public record Account(
            @Schema(requiredMode = RequiredMode.REQUIRED)
            @NotBlank(message = "Informe o usuário.") @Size(max = 320, message = "Usuário longo demais.") String username,
            @Schema(requiredMode = RequiredMode.REQUIRED)
            @NotBlank(message = "Informe a senha.") @Size(max = 1024, message = "Senha longa demais.") String password) {

        @Override
        public String toString() {
            return "Account[username=" + username + ", password=***]";
        }
    }

    ScanCredentials toCredentials(List<String> normalizedUrls, String normalizedLoginUrl) {
        String path = tokenPath == null || tokenPath.isBlank() ? null : tokenPath.strip();
        return new ScanCredentials(loginType, normalizedLoginUrl, usernameField.strip(), passwordField.strip(),
                loginType == ScanCredentials.LoginType.JSON ? path : null,
                new ScanCredentials.Account(accountA.username(), accountA.password()),
                new ScanCredentials.Account(accountB.username(), accountB.password()),
                normalizedUrls);
    }
}
