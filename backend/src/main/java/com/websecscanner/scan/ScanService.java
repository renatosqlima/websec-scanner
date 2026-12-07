package com.websecscanner.scan;

import com.websecscanner.i18n.I18n;
import com.websecscanner.finding.Finding;
import com.websecscanner.finding.FindingCatalog;
import com.websecscanner.finding.FindingRepository;
import com.websecscanner.scanner.access.CredentialsSealer;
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
    private final CredentialsSealer sealer;
    private final I18n i18n;

    public ScanService(TargetGuard targetGuard, ScanRepository scans, TargetRepository targets,
            FindingRepository findings, ApplicationEventPublisher events, FindingCatalog catalog, Clock clock,
            CredentialsSealer sealer, I18n i18n) {
        this.sealer = sealer;
        this.i18n = i18n;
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
        AuthenticationRequest authentication = request.authentication();
        if (authentication != null) {
            if (type != ScanType.ACTIVE) {
                throw new AuthenticatedScanNotAllowedException(AuthenticatedScanNotAllowedException.Reason.ACTIVE_REQUIRED);
            }
            if (!sealer.configured()) {
                throw new AuthenticatedScanNotAllowedException(AuthenticatedScanNotAllowedException.Reason.NOT_CONFIGURED);
            }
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
        var credentials = authentication == null ? null : credentials(authentication, target);
        Instant now = clock.instant();
        String url = target.uri().toString();
        Scan scan = ownerId == null
                ? Scan.anonymous(url, target.host(), type, now, now.plus(ANONYMOUS_TTL))
                : Scan.owned(ownerId, url, target.host(), type, now);
        if (credentials != null) {
            scan.markAuthenticated();
        }
        scan = scans.save(scan);
        events.publishEvent(new ScanRequestedMessage(scan.getId(),
                credentials == null ? null : sealer.seal(scan.getId(), credentials)));
        return ScanResponse.from(scan, List.of(), null, i18n::stored);
    }

    /**
     * The test accounts with every URL normalized by the guard and on the scan's exact host and port,
     * so the worker's sessions are only ever sent to the verified target.
     */
    private com.websecscanner.scanner.access.ScanCredentials credentials(AuthenticationRequest auth,
            ValidatedTarget target) {
        if (auth.accountA().username().strip().equalsIgnoreCase(auth.accountB().username().strip())) {
            throw new AuthenticatedScanNotAllowedException(AuthenticatedScanNotAllowedException.Reason.SAME_ACCOUNT);
        }
        String loginUrl = sameHost(auth.loginUrl(), target);
        List<String> urls = auth.urls().stream().map(u -> sameHost(u, target)).distinct().toList();
        return auth.toCredentials(urls, loginUrl);
    }

    private String sameHost(String url, ValidatedTarget target) {
        ValidatedTarget other = targetGuard.validate(url);
        if (!other.host().equals(target.host()) || other.port() != target.port()) {
            throw new AuthenticatedScanNotAllowedException(AuthenticatedScanNotAllowedException.Reason.OTHER_HOST);
        }
        return other.uri().toString();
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
        List<Finding> current = findings.findByScanId(id);
        Optional<Scan> previous = previousOf(scan);
        if (previous.isEmpty()) {
            return ScanResponse.from(scan, current.stream().map(f -> response(f, null)).toList(), null, i18n::stored);
        }
        Scan before = previous.get();
        FindingDiff.Result diff = FindingDiff.of(current, scan.getModuleErrors(),
                findings.findByScanId(before.getId()), before.getModuleErrors());
        List<FindingResponse> found = current.stream().map(f -> response(f, diff.changes().get(f.getId()))).toList();
        ScanComparison comparison = new ScanComparison(
                before.getId(),
                before.getScore() == null ? null : before.getScore().intValue(),
                before.getGrade(),
                before.getFinishedAt(),
                (int) diff.changes().values().stream().filter(c -> c == FindingChange.NEW).count(),
                (int) diff.changes().values().stream().filter(c -> c == FindingChange.PERSISTENT).count(),
                diff.fixed().stream().map(f -> response(f, FindingChange.FIXED)).toList(),
                List.copyOf(diff.skippedModules()));
        return ScanResponse.from(scan, found, comparison, i18n::stored);
    }

    /**
     * The scan this one is compared with: the same owner's last completed scan of the same host and
     * type (and with or without the authenticated check). Anonymous scans have no history; passive and
     * active scans run different modules, so they are never compared with each other.
     */
    private Optional<Scan> previousOf(Scan scan) {
        if (scan.getOwnerId() == null || scan.getStatus() != ScanStatus.COMPLETED) {
            return Optional.empty();
        }
        return scans.findFirstByOwnerIdAndHostAndTypeAndAuthenticatedAndStatusAndCreatedAtBeforeOrderByCreatedAtDesc(
                scan.getOwnerId(), scan.getHost(), scan.getType(), scan.isAuthenticated(), ScanStatus.COMPLETED,
                scan.getCreatedAt());
    }

    private FindingResponse response(Finding f, FindingChange change) {
        return FindingResponse.from(f, catalog.find(f.getCheckId(), i18n.locale()).orElse(null), change);
    }

    /** The user's latest scans, newest first, without findings. */
    @Transactional(readOnly = true)
    public List<ScanSummary> history(UUID ownerId) {
        return scans.findTop100ByOwnerIdOrderByCreatedAtDesc(ownerId).stream().map(ScanSummary::from).toList();
    }
}
