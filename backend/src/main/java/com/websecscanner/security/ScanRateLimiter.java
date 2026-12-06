package com.websecscanner.security;

import io.github.bucket4j.TimeMeter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Scan limit per client: IPv4 address or IPv6 /64 when anonymous, the account when logged in. */
@Component
@Profile("api")
public class ScanRateLimiter {

    private final TokenBuckets buckets;

    @Autowired
    public ScanRateLimiter(RateLimitProperties properties) {
        this(properties, TimeMeter.SYSTEM_MILLISECONDS);
    }

    ScanRateLimiter(RateLimitProperties properties, TimeMeter timeMeter) {
        this.buckets = new TokenBuckets(properties.scansPerHour(), properties.scansPerDay(), timeMeter);
    }

    public void consume(String remoteAddr) {
        buckets.consume(ClientAddress.rateLimitKey(remoteAddr));
    }

    /** Logged-in users count per account, with the same limits (keys cannot collide with IPs). */
    public void consumeForUser(java.util.UUID userId) {
        buckets.consume("user:" + userId);
    }
}
