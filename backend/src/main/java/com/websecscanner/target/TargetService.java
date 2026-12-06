package com.websecscanner.target;

import com.websecscanner.scan.ScanType;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TokenBuckets;
import com.websecscanner.target.TargetDtos.TargetResponse;
import io.github.bucket4j.TimeMeter;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Targets of the logged-in user. Every method takes the owner id; other users' targets are 404. */
@Service
@Profile("api")
public class TargetService {

    static final int MAX_TARGETS_PER_USER = 20;

    private final TargetRepository targets;
    private final TargetGuard guard;
    private final DomainVerifier verifier;
    private final Clock clock;
    /** Each verification makes DNS and HTTP requests: 20 per hour, 60 per day per user. */
    private final TokenBuckets verifyLimit = new TokenBuckets(20, 60, TimeMeter.SYSTEM_MILLISECONDS);

    public TargetService(TargetRepository targets, TargetGuard guard, DomainVerifier verifier, Clock clock) {
        this.targets = targets;
        this.guard = guard;
        this.verifier = verifier;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<TargetResponse> list(UUID ownerId) {
        return targets.findAllByOwnerIdOrderByCreatedAtDesc(ownerId).stream().map(TargetResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public TargetResponse get(UUID ownerId, UUID id) {
        return TargetResponse.from(find(ownerId, id));
    }

    /** Normalizes the host with the TargetGuard (public domains only), then stores it unverified. */
    @Transactional
    public TargetResponse create(UUID ownerId, String input) {
        String raw = input.trim();
        String host = guard.validate(raw.contains("://") ? raw : "https://" + raw).host();
        if (targets.findByOwnerIdAndHost(ownerId, host).isPresent()) {
            throw new TargetConflictException("Você já cadastrou " + host + ".");
        }
        if (targets.countByOwnerId(ownerId) >= MAX_TARGETS_PER_USER) {
            throw new TargetConflictException("Limite de " + MAX_TARGETS_PER_USER + " sites por conta atingido.");
        }
        return TargetResponse.from(targets.save(new Target(ownerId, host, clock.instant())));
    }

    /** No transaction around the DNS/HTTP check, which can take seconds. */
    public TargetResponse verify(UUID ownerId, UUID id, VerificationMethod method) {
        Target target = find(ownerId, id);
        verifyLimit.consume(ownerId.toString());
        DomainVerifier.Outcome outcome = verifier.verify(target.getHost(), target.getVerificationToken(), method);
        if (outcome != DomainVerifier.Outcome.VERIFIED) {
            throw new VerificationFailedException(outcome);
        }
        target.markVerified(method, clock.instant());
        return TargetResponse.from(targets.save(target));
    }

    /** Turns weekly monitoring on (verified sites only) or off ({@code type} null). */
    @Transactional
    public TargetResponse setMonitoring(UUID ownerId, UUID id, ScanType type) {
        Target target = find(ownerId, id);
        if (type == null) {
            target.disableMonitoring();
        } else if (!target.isVerified()) {
            throw new TargetConflictException("Verifique o site antes de ligar o monitoramento.");
        } else if (type != target.getMonitorType()) {
            target.enableMonitoring(type, clock.instant());
        }
        return TargetResponse.from(target);
    }

    @Transactional
    public void delete(UUID ownerId, UUID id) {
        targets.delete(find(ownerId, id));
    }

    private Target find(UUID ownerId, UUID id) {
        return targets.findByIdAndOwnerId(id, ownerId).orElseThrow(TargetNotFoundException::new);
    }
}
