package com.websecscanner.scan;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface ScanRepository extends JpaRepository<Scan, UUID> {

    /** Anonymous scans are reachable only by id and only until they expire. */
    @Query("""
            select s from Scan s
            where s.id = :id and s.ownerId is null
              and (s.expiresAt is null or s.expiresAt > :now)
            """)
    Optional<Scan> findAnonymousById(UUID id, Instant now);

    Optional<Scan> findByIdAndOwnerId(UUID id, UUID ownerId);

    List<Scan> findTop100ByOwnerIdOrderByCreatedAtDesc(UUID ownerId);

    boolean existsByOwnerIdAndHostAndStatusIn(UUID ownerId, String host, java.util.Collection<ScanStatus> statuses);

    /** The owner's last completed scan of the same host and type before the given time. */
    Optional<Scan> findFirstByOwnerIdAndHostAndTypeAndAuthenticatedAndStatusAndCreatedAtBeforeOrderByCreatedAtDesc(
            UUID ownerId, String host, ScanType type, boolean authenticated, ScanStatus status, Instant before);
}
