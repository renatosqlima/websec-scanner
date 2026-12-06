package com.websecscanner.scan;

import com.websecscanner.finding.FindingCatalog;
import com.websecscanner.finding.FindingRepository;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.ValidatedTarget;
import com.websecscanner.target.Target;
import com.websecscanner.target.TargetRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Profile("api")
public class ScanService {

    static final Duration ANONYMOUS_TTL = Duration.ofDays(7);

    private final TargetGuard targetGuard;
    private final ScanRepository scans;
    private final TargetRepository targets;
    private final FindingRepository findings;
    private final ApplicationEventPublisher events;
    private final FindingCatalog catalog;
    private final Clock clock;

    public ScanService(TargetGuard targetGuard, ScanRepository scans, TargetRepository targets,
            FindingRepository findings, ApplicationEventPublisher events, FindingCatalog catalog, Clock clock) {
        this.targetGuard = targetGuard;
        this.scans = scans;
        this.targets = targets;
        this.findings = findings;
        this.events = events;
        this.catalog = catalog;
        this.clock = clock;
    }

    /**
     * Validates the target, stores a PENDING scan and queues it after commit. Without an owner the
     * scan is anonymous and expires; with one it goes to the user's history.
     */
    @Transactional
    public ScanResponse create(CreateScanRequest request, UUID ownerId) {
        ScanType type = request.type() == null ? ScanType.PASSIVE : request.type();
        if (type == ScanType.ACTIVE && ownerId == null) {
            throw new ActiveScanNotAllowedException(ActiveScanNotAllowedException.Reason.LOGIN_REQUIRED);
        }
        ValidatedTarget target = targetGuard.validate(request.url());
        if (type == ScanType.ACTIVE) {
            // Exact host: www.exemplo.com and exemplo.com are verified separately. The worker checks the
            // proof again right before the scan runs.
            boolean verified = targets.findByOwnerIdAndHost(ownerId, target.host()).map(Target::isVerified).orElse(false);
            if (!verified) {
                throw new ActiveScanNotAllowedException(ActiveScanNotAllowedException.Reason.DOMAIN_NOT_VERIFIED);
            }
        }
        Instant now = clock.instant();
        String url = target.uri().toString();
        Scan scan = scans.save(ownerId == null
                ? Scan.anonymous(url, target.host(), type, now, now.plus(ANONYMOUS_TTL))
                : Scan.owned(ownerId, url, target.host(), type, now));
        events.publishEvent(new ScanRequestedMessage(scan.getId()));
        return ScanResponse.from(scan, List.of());
    }

    /**
     * A scan by id: the viewer's own scan, or an anonymous one that has not expired. Scans of other
     * users are reported as not found, never as forbidden, so their ids leak nothing.
     */
    @Transactional(readOnly = true)
    public ScanResponse get(UUID id, UUID viewerId) {
        Optional<Scan> own = viewerId == null ? Optional.empty() : scans.findByIdAndOwnerId(id, viewerId);
        Scan scan = own.or(() -> scans.findAnonymousById(id, clock.instant()))
                .orElseThrow(ScanNotFoundException::new);
        var found = findings.findByScanId(id).stream()
                .map(f -> FindingResponse.from(f, catalog.find(f.getCheckId()).orElse(null)))
                .toList();
        return ScanResponse.from(scan, found);
    }

    /** The user's latest scans, newest first, without findings. */
    @Transactional(readOnly = true)
    public List<ScanSummary> history(UUID ownerId) {
        return scans.findTop100ByOwnerIdOrderByCreatedAtDesc(ownerId).stream().map(ScanSummary::from).toList();
    }
}
