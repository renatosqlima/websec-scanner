package com.websecscanner.scan;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public record ScanResponse(
        UUID id,
        String url,
        String host,
        ScanType type,
        ScanStatus status,
        Integer score,
        String grade,
        Map<String, String> moduleErrors,
        Instant createdAt,
        Instant startedAt,
        Instant finishedAt,
        Instant expiresAt,
        List<FindingResponse> findings) {

    static ScanResponse from(Scan s, List<FindingResponse> findings) {
        return new ScanResponse(
                s.getId(), s.getUrl(), s.getHost(), s.getType(), s.getStatus(),
                s.getScore() == null ? null : s.getScore().intValue(), s.getGrade(), s.getModuleErrors(),
                s.getCreatedAt(), s.getStartedAt(), s.getFinishedAt(), s.getExpiresAt(), findings);
    }
}
