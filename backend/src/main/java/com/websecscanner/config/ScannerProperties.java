package com.websecscanner.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Scanner settings.
 *
 * @param testAllowlist hosts ({@code host} or {@code host:port}) that skip the SSRF address checks.
 *     Only allowed with the {@code test} profile (Juice Shop); the app refuses to start otherwise.
 */
@ConfigurationProperties("scanner")
public record ScannerProperties(List<String> testAllowlist) {

    public ScannerProperties {
        testAllowlist = testAllowlist == null ? List.of() : List.copyOf(testAllowlist);
    }
}
