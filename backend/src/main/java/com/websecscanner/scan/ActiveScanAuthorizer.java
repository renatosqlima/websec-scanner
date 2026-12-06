package com.websecscanner.scan;

import com.websecscanner.target.DomainVerifier;
import com.websecscanner.target.Target;
import com.websecscanner.target.TargetRepository;
import java.util.Optional;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Checks, in the worker and right before an active scan, that the owner still proves ownership of
 * the exact host. The API checked the stored flag when the scan was created; here the DNS record or
 * the .well-known file is fetched again, because the proof may have been removed since then.
 */
@Component
@Profile("worker")
public class ActiveScanAuthorizer {

    static final String NOT_VERIFIED_MESSAGE =
            "O domínio não está verificado para esta conta. Verifique o site em Meus sites e rode o scan de novo.";
    static final String PROOF_GONE_MESSAGE =
            "A prova de que o domínio é seu não foi encontrada de novo antes do scan: ";

    private final TargetRepository targets;
    private final DomainVerifier verifier;
    private final TransactionTemplate tx;

    public ActiveScanAuthorizer(TargetRepository targets, DomainVerifier verifier, TransactionTemplate tx) {
        this.targets = targets;
        this.verifier = verifier;
        this.tx = tx;
    }

    /** Empty when the active scan may run; otherwise the pt-BR reason it may not. */
    public Optional<String> refusal(Scan scan) {
        if (scan.getType() != ScanType.ACTIVE) {
            return Optional.empty();
        }
        if (scan.getOwnerId() == null) {
            return Optional.of(NOT_VERIFIED_MESSAGE);
        }
        Target target = targets.findByOwnerIdAndHost(scan.getOwnerId(), scan.getHost()).orElse(null);
        if (target == null || !target.isVerified()) {
            return Optional.of(NOT_VERIFIED_MESSAGE);
        }
        // Network call outside any transaction.
        DomainVerifier.Outcome outcome =
                verifier.verify(target.getHost(), target.getVerificationToken(), target.getVerificationMethod());
        if (outcome == DomainVerifier.Outcome.VERIFIED) {
            return Optional.empty();
        }
        if (outcome != DomainVerifier.Outcome.UNREACHABLE) {
            // The proof is gone: the user has to verify again. A site that is just down keeps its flag.
            tx.executeWithoutResult(status -> targets.findById(target.getId()).ifPresent(Target::markUnverified));
        }
        return Optional.of(PROOF_GONE_MESSAGE + outcome.message());
    }
}
