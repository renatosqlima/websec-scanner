package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** A completed scan against the previous completed scan of the same user, host and type. */
public record ScanComparison(
        @Schema(requiredMode = RequiredMode.REQUIRED) UUID previousScanId,
        Integer previousScore,
        String previousGrade,
        Instant previousFinishedAt,
        @Schema(requiredMode = RequiredMode.REQUIRED) int newCount,
        @Schema(requiredMode = RequiredMode.REQUIRED) int persistentCount,
        @Schema(requiredMode = RequiredMode.REQUIRED, description = "Achados do scan anterior que não aparecem mais")
        List<FindingResponse> fixed,
        @Schema(requiredMode = RequiredMode.REQUIRED,
                description = "Módulos que falharam em um dos scans e por isso ficaram fora da comparação")
        List<String> skippedModules) {
}
