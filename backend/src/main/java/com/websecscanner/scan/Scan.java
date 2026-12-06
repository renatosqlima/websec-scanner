package com.websecscanner.scan;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "scan")
public class Scan {

    @Id
    private UUID id;

    @Column(name = "owner_id")
    private UUID ownerId;

    @Column(nullable = false, length = 2048)
    private String url;

    @Column(nullable = false, length = 253)
    private String host;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private ScanType type;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private ScanStatus status;

    private Short score;

    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(length = 1)
    private String grade;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "module_errors", nullable = false)
    private Map<String, String> moduleErrors = new LinkedHashMap<>();

    @Column(nullable = false)
    private short attempts;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "started_at")
    private Instant startedAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    @Column(name = "expires_at")
    private Instant expiresAt;

    /** Started by the weekly monitoring, not by the user. */
    @Column(nullable = false)
    private boolean scheduled;

    /** Ran the access-control check with two test accounts (the credentials are never stored). */
    @Column(nullable = false)
    private boolean authenticated;

    protected Scan() {
    }

    /** New anonymous scan, waiting in the queue. */
    public static Scan anonymous(String url, String host, ScanType type, Instant now, Instant expiresAt) {
        Scan scan = new Scan();
        scan.id = UUID.randomUUID();
        scan.url = Objects.requireNonNull(url);
        scan.host = Objects.requireNonNull(host);
        scan.type = Objects.requireNonNull(type);
        scan.status = ScanStatus.PENDING;
        scan.createdAt = now;
        scan.expiresAt = expiresAt;
        return scan;
    }

    /** Scan of a logged-in user: kept in the history, no expiry. */
    public static Scan owned(UUID ownerId, String url, String host, ScanType type, Instant now) {
        Scan scan = anonymous(url, host, type, now, null);
        scan.ownerId = Objects.requireNonNull(ownerId);
        return scan;
    }

    /** Scan started by the weekly monitoring of one of the user's verified sites. */
    public static Scan scheduled(UUID ownerId, String url, String host, ScanType type, Instant now) {
        Scan scan = owned(ownerId, url, host, type, now);
        scan.scheduled = true;
        return scan;
    }

    public boolean isScheduled() {
        return scheduled;
    }

    public void markAuthenticated() {
        authenticated = true;
    }

    public boolean isAuthenticated() {
        return authenticated;
    }

    public void markRunning(Instant now) {
        status = ScanStatus.RUNNING;
        attempts++;
        if (startedAt == null) {
            startedAt = now;
        }
    }

    public void markCompleted(int score, String grade, Map<String, String> moduleErrors, Instant now) {
        this.status = ScanStatus.COMPLETED;
        this.score = (short) score;
        this.grade = grade;
        this.moduleErrors = new LinkedHashMap<>(moduleErrors);
        this.finishedAt = now;
    }

    public void markFailed(Instant now) {
        status = ScanStatus.FAILED;
        finishedAt = now;
    }

    /** FAILED with a user-facing reason stored in moduleErrors under {@code key}. */
    public void markFailed(String key, String message, Instant now) {
        moduleErrors = new LinkedHashMap<>(moduleErrors);
        moduleErrors.put(key, message);
        markFailed(now);
    }

    public UUID getId() {
        return id;
    }

    public UUID getOwnerId() {
        return ownerId;
    }

    public String getUrl() {
        return url;
    }

    public String getHost() {
        return host;
    }

    public ScanType getType() {
        return type;
    }

    public ScanStatus getStatus() {
        return status;
    }

    public Short getScore() {
        return score;
    }

    public String getGrade() {
        return grade;
    }

    public Map<String, String> getModuleErrors() {
        return Map.copyOf(moduleErrors);
    }

    public int getAttempts() {
        return attempts;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public Instant getFinishedAt() {
        return finishedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
