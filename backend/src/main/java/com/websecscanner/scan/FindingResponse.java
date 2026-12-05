package com.websecscanner.scan;

import com.websecscanner.finding.Finding;
import com.websecscanner.finding.Severity;
import java.util.Map;
import java.util.UUID;

public record FindingResponse(
        UUID id, String module, String checkId, Severity severity, String owaspCategory, Map<String, Object> evidence) {

    static FindingResponse from(Finding f) {
        return new FindingResponse(
                f.getId(), f.getModule(), f.getCheckId(), f.getSeverity(), f.getOwaspCategory(), f.getEvidence());
    }
}
