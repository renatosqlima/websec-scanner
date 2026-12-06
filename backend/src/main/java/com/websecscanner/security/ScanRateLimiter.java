package com.websecscanner.security;

import io.github.bucket4j.TimeMeter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Per-client limit on anonymous scans (IPv4 address or IPv6 /64). */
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
}
