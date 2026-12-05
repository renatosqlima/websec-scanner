package com.websecscanner.finding;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "finding")
public class Finding {

    @Id
    private UUID id;

    @Column(name = "scan_id", nullable = false)
    private UUID scanId;

    @Column(nullable = false, length = 64)
    private String module;

    @Column(name = "check_id", nullable = false, length = 128)
    private String checkId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Severity severity;

    @Column(name = "owasp_category", length = 16)
    private String owaspCategory;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false)
    private Map<String, Object> evidence = new LinkedHashMap<>();

    @Column(nullable = false, length = 128)
    private String fingerprint;

    protected Finding() {
    }

    public Finding(UUID scanId, String module, String checkId, Severity severity, String owaspCategory,
            Map<String, Object> evidence, String fingerprint) {
        this.id = UUID.randomUUID();
        this.scanId = scanId;
        this.module = module;
        this.checkId = checkId;
        this.severity = severity;
        this.owaspCategory = owaspCategory;
        this.evidence = new LinkedHashMap<>(evidence);
        this.fingerprint = fingerprint;
    }

    public UUID getId() {
        return id;
    }

    public UUID getScanId() {
        return scanId;
    }

    public String getModule() {
        return module;
    }

    public String getCheckId() {
        return checkId;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getOwaspCategory() {
        return owaspCategory;
    }

    public Map<String, Object> getEvidence() {
        return Map.copyOf(evidence);
    }

    public String getFingerprint() {
        return fingerprint;
    }
}
