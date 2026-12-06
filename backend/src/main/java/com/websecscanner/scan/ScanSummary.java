package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import java.time.Instant;
import java.util.UUID;

/** A scan in the history list (no findings). */
public record ScanSummary(
        @Schema(requiredMode = RequiredMode.REQUIRED) UUID id,
        @Schema(requiredMode = RequiredMode.REQUIRED) String url,
        @Schema(requiredMode = RequiredMode.REQUIRED) String host,
        @Schema(requiredMode = RequiredMode.REQUIRED) ScanType type,
        @Schema(requiredMode = RequiredMode.REQUIRED) ScanStatus status,
        Integer score,
        String grade,
        @Schema(requiredMode = RequiredMode.REQUIRED) Instant createdAt,
        Instant finishedAt,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Iniciado pelo monitoramento semanal") boolean scheduled,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Scan autenticado (controle de acesso com duas contas)") boolean authenticated) {

    static ScanSummary from(Scan s) {
        return new ScanSummary(s.getId(), s.getUrl(), s.getHost(), s.getType(), s.getStatus(),
                s.getScore() == null ? null : s.getScore().intValue(), s.getGrade(), s.getCreatedAt(),
                s.getFinishedAt(), s.isScheduled(), s.isAuthenticated());
    }
}
