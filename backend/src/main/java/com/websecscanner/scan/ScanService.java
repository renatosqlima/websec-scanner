package com.websecscanner.scan;

import com.websecscanner.finding.FindingCatalog;
import com.websecscanner.finding.FindingRepository;
import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.ValidatedTarget;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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
    private final FindingRepository findings;
    private final ApplicationEventPublisher events;
    private final FindingCatalog catalog;
    private final Clock clock;

    public ScanService(TargetGuard targetGuard, ScanRepository scans, FindingRepository findings,
            ApplicationEventPublisher events, FindingCatalog catalog, Clock clock) {
        this.targetGuard = targetGuard;
        this.scans = scans;
        this.findings = findings;
        this.events = events;
        this.catalog = catalog;
        this.clock = clock;
    }

    /** Validates the target, stores a PENDING scan and queues it after commit. */
    @Transactional
    public ScanResponse createAnonymous(CreateScanRequest request) {
        ScanType type = request.type() == null ? ScanType.PASSIVE : request.type();
        if (type != ScanType.PASSIVE) {
            throw new ActiveScanNotAllowedException();
        }
        ValidatedTarget target = targetGuard.validate(request.url());
        Instant now = clock.instant();
        Scan scan = scans.save(Scan.anonymous(
                target.uri().toString(), target.host(), type, now, now.plus(ANONYMOUS_TTL)));
        events.publishEvent(new ScanRequestedMessage(scan.getId()));
        return ScanResponse.from(scan, java.util.List.of());
    }

    @Transactional(readOnly = true)
    public ScanResponse getAnonymous(UUID id) {
        Scan scan = scans.findAnonymousById(id, clock.instant()).orElseThrow(ScanNotFoundException::new);
        var found = findings.findByScanId(id).stream()
                .map(f -> FindingResponse.from(f, catalog.find(f.getCheckId()).orElse(null)))
                .toList();
        return ScanResponse.from(scan, found);
    }
}
