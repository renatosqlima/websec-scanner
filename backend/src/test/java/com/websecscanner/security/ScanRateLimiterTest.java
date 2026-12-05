package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.bucket4j.TimeMeter;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class ScanRateLimiterTest {

    /** Manual clock for the buckets. */
    static final class FakeTime implements TimeMeter {
        long nanos;

        @Override
        public long currentTimeNanos() {
            return nanos;
        }

        @Override
        public boolean isWallClockBased() {
            return false;
        }

        void advance(Duration d) {
            nanos += d.toNanos();
        }
    }

    private final FakeTime time = new FakeTime();
    private final ScanRateLimiter limiter = new ScanRateLimiter(new RateLimitProperties(2, 3), time);

    @Test
    void allowsTheHourlyBurstThenAsksToWait() {
        limiter.consume("203.0.113.7");
        limiter.consume("203.0.113.7");

        assertThatThrownBy(() -> limiter.consume("203.0.113.7"))
                .isInstanceOfSatisfying(RateLimitedException.class, e ->
                        assertThat(e.retryAfter()).isPositive().isLessThanOrEqualTo(Duration.ofMinutes(30)));
        assertThatNoException().isThrownBy(() -> limiter.consume("203.0.113.8"));
    }

    @Test
    void refillsOverTimeButTheDailyLimitStillHolds() {
        limiter.consume("203.0.113.7");
        limiter.consume("203.0.113.7");
        time.advance(Duration.ofHours(1));
        limiter.consume("203.0.113.7");

        // Hourly bucket is not empty, but 3 of the 3 daily scans were used.
        assertThatThrownBy(() -> limiter.consume("203.0.113.7"))
                .isInstanceOfSatisfying(RateLimitedException.class, e ->
                        assertThat(e.retryAfter()).isGreaterThan(Duration.ofHours(1)));
        time.advance(Duration.ofDays(1));
        assertThatNoException().isThrownBy(() -> limiter.consume("203.0.113.7"));
    }

    @Test
    void rejectsNonPositiveLimits() {
        assertThatThrownBy(() -> new RateLimitProperties(0, 10)).isInstanceOf(IllegalArgumentException.class);
        assertThat(new RateLimitProperties(null, null)).isEqualTo(new RateLimitProperties(10, 30));
    }
}
