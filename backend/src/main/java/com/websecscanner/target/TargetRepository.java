package com.websecscanner.target;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Every query takes the owner: a user never reaches another user's targets. */
public interface TargetRepository extends JpaRepository<Target, UUID> {

    Optional<Target> findByIdAndOwnerId(UUID id, UUID ownerId);

    List<Target> findAllByOwnerIdOrderByCreatedAtDesc(UUID ownerId);

    Optional<Target> findByOwnerIdAndHost(UUID ownerId, String host);

    long countByOwnerId(UUID ownerId);
}
