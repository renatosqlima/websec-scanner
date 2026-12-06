package com.websecscanner.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.TimeMeter;
import java.time.Duration;

/**
 * Hourly and daily token buckets per key, in memory. With several API instances each one counts on
 * its own (fine for the single-VPS deploy; a shared store would be needed to scale out).
 */
public class TokenBuckets {

    /** Bounds memory under a flood of distinct keys; idle buckets are full again after a day. */
    static final int MAX_KEYS = 100_000;

    private final int perHour;
    private final int perDay;
    private final TimeMeter timeMeter;
    private final Cache<String, Bucket> buckets = Caffeine.newBuilder()
            .maximumSize(MAX_KEYS)
            .expireAfterAccess(Duration.ofDays(1))
            .build();

    public TokenBuckets(int perHour, int perDay, TimeMeter timeMeter) {
        this.perHour = perHour;
        this.perDay = perDay;
        this.timeMeter = timeMeter;
    }

    /** Takes one token for the key, or throws with how long to wait. */
    public void consume(String key) {
        Bucket bucket = buckets.get(key, k -> Bucket.builder()
                .addLimit(limit -> limit.capacity(perHour).refillGreedy(perHour, Duration.ofHours(1)))
                .addLimit(limit -> limit.capacity(perDay).refillGreedy(perDay, Duration.ofDays(1)))
                .withCustomTimePrecision(timeMeter)
                .build());
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);
        if (!probe.isConsumed()) {
            long seconds = Math.max(1, Duration.ofNanos(probe.getNanosToWaitForRefill()).toSeconds());
            throw new RateLimitedException(Duration.ofSeconds(seconds));
        }
    }
}
