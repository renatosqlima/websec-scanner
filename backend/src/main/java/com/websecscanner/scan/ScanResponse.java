package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;

public record ScanResponse(
        @Schema(requiredMode = RequiredMode.REQUIRED) UUID id,
        @Schema(requiredMode = RequiredMode.REQUIRED) String url,
        @Schema(requiredMode = RequiredMode.REQUIRED) String host,
        @Schema(requiredMode = RequiredMode.REQUIRED) ScanType type,
        @Schema(requiredMode = RequiredMode.REQUIRED) ScanStatus status,
        @Schema(description = "0 a 100; nulo até o scan terminar") Integer score,
        @Schema(description = "A a F; nulo até o scan terminar") String grade,
        @Schema(requiredMode = RequiredMode.REQUIRED) Map<String, String> moduleErrors,
        @Schema(requiredMode = RequiredMode.REQUIRED) Instant createdAt,
        Instant startedAt,
        Instant finishedAt,
        @Schema(description = "Só scans anônimos expiram; nulo nos scans de usuários") Instant expiresAt,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Iniciado pelo monitoramento semanal") boolean scheduled,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Scan autenticado (controle de acesso com duas contas)") boolean authenticated,
        @Schema(requiredMode = RequiredMode.REQUIRED) List<FindingResponse> findings,
        @Schema(description = "Comparação com o scan anterior do mesmo site (só scans concluídos de usuários com um scan anterior)")
        ScanComparison comparison) {

    /** {@code text} turns a stored module error into the reader's language. */
    static ScanResponse from(Scan s, List<FindingResponse> findings, ScanComparison comparison,
            UnaryOperator<String> text) {
        Map<String, String> errors = new LinkedHashMap<>();
        s.getModuleErrors().forEach((module, message) -> errors.put(module, text.apply(message)));
        return new ScanResponse(
                s.getId(), s.getUrl(), s.getHost(), s.getType(), s.getStatus(),
                s.getScore() == null ? null : s.getScore().intValue(), s.getGrade(), errors,
                s.getCreatedAt(), s.getStartedAt(), s.getFinishedAt(), s.getExpiresAt(), s.isScheduled(), s.isAuthenticated(), findings,
                comparison);
    }
}
