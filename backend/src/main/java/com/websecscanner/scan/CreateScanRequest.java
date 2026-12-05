package com.websecscanner.scan;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * @param url application URL
 * @param type PASSIVE when omitted; ACTIVE needs login and a verified domain (later phases)
 */
public record CreateScanRequest(
        @NotBlank(message = "Informe a URL.") @Size(max = 2048, message = "A URL é longa demais.") String url,
        ScanType type) {
}
