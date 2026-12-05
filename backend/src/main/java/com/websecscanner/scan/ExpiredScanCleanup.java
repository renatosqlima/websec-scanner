package com.websecscanner.scan;

import java.time.Clock;
import java.sql.Timestamp;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Deletes anonymous scans past their expiry (7 days); findings go with them (ON DELETE CASCADE).
 * Runs in the api profile, in small batches so it never holds long locks. Scans still RUNNING are
 * left for the next run. Idempotent: several API instances may run it at once.
 */
@Component
@Profile("api")
public class ExpiredScanCleanup {

    static final int BATCH_SIZE = 500;
    private static final Logger log = LoggerFactory.getLogger(ExpiredScanCleanup.class);

    private final JdbcTemplate jdbc;
    private final Clock clock;

    public ExpiredScanCleanup(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    @Scheduled(cron = "${scanner.cleanup.cron:0 17 * * * *}")
    public void run() {
        int total = deleteExpired();
        if (total > 0) {
            log.info("Deleted {} expired anonymous scans", total);
        }
    }

    int deleteExpired() {
        Timestamp now = Timestamp.from(clock.instant());
        int total = 0;
        int deleted;
        do {
            deleted = jdbc.update("""
                    DELETE FROM scan WHERE id IN (
                        SELECT id FROM scan
                        WHERE owner_id IS NULL AND expires_at IS NOT NULL AND expires_at <= ?
                          AND status <> 'RUNNING'
                        LIMIT ?)
                    """, now, BATCH_SIZE);
            total += deleted;
        } while (deleted == BATCH_SIZE);
        return total;
    }
}
