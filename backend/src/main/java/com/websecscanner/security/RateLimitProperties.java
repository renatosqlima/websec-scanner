package com.websecscanner.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Limits for anonymous scans, per client (IPv4 address or IPv6 /64). Both apply at once.
 *
 * @param scansPerHour burst allowed in an hour
 * @param scansPerDay total allowed in a day
 */
@ConfigurationProperties("scanner.rate-limit")
public record RateLimitProperties(Integer scansPerHour, Integer scansPerDay) {

    public RateLimitProperties {
        scansPerHour = scansPerHour == null ? 10 : scansPerHour;
        scansPerDay = scansPerDay == null ? 30 : scansPerDay;
        if (scansPerHour < 1 || scansPerDay < 1) {
            throw new IllegalArgumentException("scanner.rate-limit values must be positive");
        }
    }
}
