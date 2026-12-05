package com.websecscanner.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.TimeMeter;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Token buckets per client for anonymous scans. In memory: with several API instances each one
 * counts on its own (fine for the single-VPS deploy; a shared store would be needed to scale out).
 */
@Component
@Profile("api")
public class ScanRateLimiter {

    /** Bounds memory under a flood of distinct addresses; idle buckets are full again after a day. */
    static final int MAX_CLIENTS = 100_000;

    private final RateLimitProperties properties;
    private final TimeMeter timeMeter;
    private final Cache<String, Bucket> buckets = Caffeine.newBuilder()
            .maximumSize(MAX_CLIENTS)
            .expireAfterAccess(Duration.ofDays(1))
            .build();

    @Autowired
    public ScanRateLimiter(RateLimitProperties properties) {
        this(properties, TimeMeter.SYSTEM_MILLISECONDS);
    }

    ScanRateLimiter(RateLimitProperties properties, TimeMeter timeMeter) {
        this.properties = properties;
        this.timeMeter = timeMeter;
    }

    /** Takes one scan from the client's quota, or throws with how long to wait. */
    public void consume(String remoteAddr) {
        Bucket bucket = buckets.get(ClientAddress.rateLimitKey(remoteAddr), key -> newBucket());
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);
        if (!probe.isConsumed()) {
            long seconds = Math.max(1, Duration.ofNanos(probe.getNanosToWaitForRefill()).toSeconds());
            throw new RateLimitedException(Duration.ofSeconds(seconds));
        }
    }

    private Bucket newBucket() {
        int hour = properties.scansPerHour();
        int day = properties.scansPerDay();
        return Bucket.builder()
                .addLimit(limit -> limit.capacity(hour).refillGreedy(hour, Duration.ofHours(1)))
                .addLimit(limit -> limit.capacity(day).refillGreedy(day, Duration.ofDays(1)))
                .withCustomTimePrecision(timeMeter)
                .build();
    }
}
