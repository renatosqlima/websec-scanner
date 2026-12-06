package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * @param url application URL
 * @param type PASSIVE when omitted; ACTIVE needs login and a verified domain
 * @param turnstileToken token of the Cloudflare Turnstile widget (anonymous scans)
 * @param authentication two test accounts for the access-control check (ACTIVE only)
 */
public record CreateScanRequest(
        @NotBlank(message = "Informe a URL.") @Size(max = 2048, message = "A URL é longa demais.") String url,
        ScanType type,
        @Size(max = 2048, message = "A verificação anti-robô é inválida.") String turnstileToken,
        @Schema(description = "Scan autenticado: duas contas de teste, usadas só neste scan e nunca guardadas")
        @Valid AuthenticationRequest authentication) {

    public CreateScanRequest(String url, ScanType type, String turnstileToken) {
        this(url, type, turnstileToken, null);
    }

    @Override
    public String toString() {
        return "CreateScanRequest[url=" + url + ", type=" + type + ", authenticated=" + (authentication != null) + "]";
    }
}
