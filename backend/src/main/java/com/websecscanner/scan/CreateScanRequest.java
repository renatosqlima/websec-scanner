package com.websecscanner.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * @param url application URL
 * @param type PASSIVE when omitted; ACTIVE needs login and a verified domain (later phases)
 * @param turnstileToken token of the Cloudflare Turnstile widget (anonymous scans)
 */
public record CreateScanRequest(
        @NotBlank(message = "Informe a URL.") @Size(max = 2048, message = "A URL é longa demais.") String url,
        ScanType type,
        @Size(max = 2048, message = "A verificação anti-robô é inválida.") String turnstileToken) {
}
