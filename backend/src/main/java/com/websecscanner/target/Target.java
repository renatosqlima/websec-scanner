package com.websecscanner.target;

import com.websecscanner.scan.ScanType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

@Entity
@Table(name = "target")
public class Target {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Id
    private UUID id;

    @Column(name = "owner_id", nullable = false)
    private UUID ownerId;

    @Column(nullable = false, length = 253)
    private String host;

    @Column(name = "verification_token", nullable = false, length = 64)
    private String verificationToken;

    @Enumerated(EnumType.STRING)
    @Column(name = "verification_method", length = 16)
    private VerificationMethod verificationMethod;

    @Column(name = "verified_at")
    private Instant verifiedAt;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    /** Scan type of the weekly monitoring; null when monitoring is off. */
    @Enumerated(EnumType.STRING)
    @Column(name = "monitor_type", length = 16)
    private ScanType monitorType;

    @Column(name = "next_scan_at")
    private Instant nextScanAt;

    protected Target() {
    }

    public Target(UUID ownerId, String host, Instant now) {
        this.id = UUID.randomUUID();
        this.ownerId = ownerId;
        this.host = host;
        this.verificationToken = newToken();
        this.createdAt = now;
    }

    /** 32 random bytes, URL-safe: fits a DNS TXT string and a one-line file. */
    static String newToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public void markVerified(VerificationMethod method, Instant now) {
        this.verificationMethod = method;
        this.verifiedAt = now;
    }

    /** The proof is gone (checked again before active scans): monitoring stops too. */
    public void markUnverified() {
        this.verificationMethod = null;
        this.verifiedAt = null;
        disableMonitoring();
    }

    /** Weekly scans of this type; the first one runs at the next scheduler tick. */
    public void enableMonitoring(ScanType type, Instant now) {
        this.monitorType = type;
        this.nextScanAt = now;
    }

    public void disableMonitoring() {
        this.monitorType = null;
        this.nextScanAt = null;
    }

    /** Pushes the next monitoring scan to {@code next}. */
    public void scheduleNext(Instant next) {
        this.nextScanAt = next;
    }

    public ScanType getMonitorType() {
        return monitorType;
    }

    public Instant getNextScanAt() {
        return nextScanAt;
    }

    public boolean isVerified() {
        return verifiedAt != null;
    }

    public UUID getId() {
        return id;
    }

    public UUID getOwnerId() {
        return ownerId;
    }

    public String getHost() {
        return host;
    }

    public String getVerificationToken() {
        return verificationToken;
    }

    public VerificationMethod getVerificationMethod() {
        return verificationMethod;
    }

    public Instant getVerifiedAt() {
        return verifiedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
