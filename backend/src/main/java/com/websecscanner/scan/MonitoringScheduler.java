package com.websecscanner.scan;

import com.websecscanner.security.TargetGuard;
import com.websecscanner.security.TargetRejectedException;
import com.websecscanner.security.ValidatedTarget;
import com.websecscanner.target.Target;
import com.websecscanner.target.TargetRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Profile;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Weekly monitoring: every few minutes, starts the scans of verified sites whose next scan is due.
 * Scheduled scans belong to the site's owner, skip the per-user scan limit (20 sites a week at most)
 * and are queued like any other; the worker still re-checks the domain proof before an active one.
 */
@Component
@Profile("api")
public class MonitoringScheduler {

    static final Duration INTERVAL = Duration.ofDays(7);
    /** A scan of the site is still queued or running: try again later instead of piling up. */
    static final Duration BUSY_RETRY = Duration.ofHours(1);
    /** The domain now resolves somewhere it may not be scanned: try again tomorrow. */
    static final Duration REJECTED_RETRY = Duration.ofDays(1);
    static final int BATCH = 20;

    private static final Logger log = LoggerFactory.getLogger(MonitoringScheduler.class);

    private final TargetRepository targets;
    private final ScanRepository scans;
    private final TargetGuard guard;
    private final ApplicationEventPublisher events;
    private final Clock clock;

    public MonitoringScheduler(TargetRepository targets, ScanRepository scans, TargetGuard guard,
            ApplicationEventPublisher events, Clock clock) {
        this.targets = targets;
        this.scans = scans;
        this.guard = guard;
        this.events = events;
        this.clock = clock;
    }

    /** Starts the due scans; returns how many were queued. */
    @Scheduled(cron = "${scanner.monitoring.cron:0 */5 * * * *}")
    @Transactional
    public int runDue() {
        Instant now = clock.instant();
        List<Target> due = targets.lockDueForMonitoring(now, BATCH);
        int queued = 0;
        for (Target target : due) {
            if (!target.isVerified() || target.getMonitorType() == null) {
                target.disableMonitoring();
                continue;
            }
            if (scans.existsByOwnerIdAndHostAndStatusIn(target.getOwnerId(), target.getHost(),
                    List.of(ScanStatus.PENDING, ScanStatus.RUNNING))) {
                target.scheduleNext(now.plus(BUSY_RETRY));
                continue;
            }
            ValidatedTarget validated;
            try {
                validated = guard.validate("https://" + target.getHost() + "/");
            } catch (TargetRejectedException e) {
                log.info("Monitoring of target {} postponed: {}", target.getId(), e.reason());
                target.scheduleNext(now.plus(REJECTED_RETRY));
                continue;
            }
            Scan scan = scans.save(Scan.scheduled(target.getOwnerId(), validated.uri().toString(), validated.host(),
                    target.getMonitorType(), now));
            // Queued after this transaction commits (ScanRequestPublisher is a transactional listener).
            events.publishEvent(new ScanRequestedMessage(scan.getId()));
            target.scheduleNext(now.plus(INTERVAL));
            queued++;
        }
        return queued;
    }
}
