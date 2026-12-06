package com.websecscanner.target;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

/** Every query takes the owner: a user never reaches another user's targets. */
public interface TargetRepository extends JpaRepository<Target, UUID> {

    Optional<Target> findByIdAndOwnerId(UUID id, UUID ownerId);

    List<Target> findAllByOwnerIdOrderByCreatedAtDesc(UUID ownerId);

    Optional<Target> findByOwnerIdAndHost(UUID ownerId, String host);

    long countByOwnerId(UUID ownerId);

    /**
     * Monitored sites whose next scan is due, locked so two api instances never start the same one
     * (the other instance skips the locked rows).
     */
    @Query(value = """
            SELECT * FROM target
            WHERE next_scan_at <= :now
            ORDER BY next_scan_at
            LIMIT :limit
            FOR UPDATE SKIP LOCKED
            """, nativeQuery = true)
    List<Target> lockDueForMonitoring(Instant now, int limit);
}
