package com.websecscanner.config;

import com.websecscanner.security.turnstile.TurnstileGuard;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Settings the frontend needs at runtime, so one build works in every environment. */
@RestController
@Tag(name = "config")
@RequestMapping(path = "/api/config", produces = "application/json")
@Profile("api")
public class PublicConfigController {

    public record PublicConfig(
            @Schema(description = "Chave pública do Turnstile; nula quando a verificação está desligada")
            String turnstileSiteKey) {
    }

    private final TurnstileGuard turnstile;

    public PublicConfigController(TurnstileGuard turnstile) {
        this.turnstile = turnstile;
    }

    @GetMapping
    @Operation(operationId = "getPublicConfig", summary = "Configuração pública do frontend")
    public PublicConfig get() {
        return new PublicConfig(turnstile.siteKey());
    }
}
