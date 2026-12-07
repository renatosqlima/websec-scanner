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
        @Schema(requiredMode = RequiredMode.REQUIRED) @NotNull(message = "{validation.loginType.required}")
        ScanCredentials.LoginType loginType,
        @Schema(requiredMode = RequiredMode.REQUIRED)
        @NotBlank(message = "{validation.loginUrl.required}") @Size(max = 2048, message = "{validation.loginUrl.tooLong}")
        String loginUrl,
        @Schema(requiredMode = RequiredMode.REQUIRED)
        @NotBlank(message = "{validation.usernameField.required}") @Size(max = 100, message = "{validation.field.tooLong}")
        String usernameField,
        @Schema(requiredMode = RequiredMode.REQUIRED)
        @NotBlank(message = "{validation.passwordField.required}") @Size(max = 100, message = "{validation.field.tooLong}")
        String passwordField,
        @Size(max = 200, message = "{validation.tokenPath.tooLong}") String tokenPath,
        @Schema(requiredMode = RequiredMode.REQUIRED) @NotNull(message = "{validation.accountA.required}") @Valid Account accountA,
        @Schema(requiredMode = RequiredMode.REQUIRED) @NotNull(message = "{validation.accountB.required}") @Valid Account accountB,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Páginas da conta A (mesmo host do scan), até 20")
        @NotEmpty(message = "{validation.pages.required}") @Size(max = 20, message = "{validation.pages.max}")
        List<@NotBlank(message = "{validation.page.blank}") @Size(max = 2048, message = "{validation.page.tooLong}") String> urls) {

    public record Account(
            @Schema(requiredMode = RequiredMode.REQUIRED)
            @NotBlank(message = "{validation.username.required}") @Size(max = 320, message = "{validation.username.tooLong}") String username,
            @Schema(requiredMode = RequiredMode.REQUIRED)
            @NotBlank(message = "{validation.password.required}") @Size(max = 1024, message = "{validation.password.tooLong}") String password) {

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
