package com.websecscanner;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

// No username/password users: login is only with GitHub or Google.
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@ConfigurationPropertiesScan
public class WebsecScannerApplication {

    public static void main(String[] args) {
        SpringApplication.run(WebsecScannerApplication.class, args);
    }
}
