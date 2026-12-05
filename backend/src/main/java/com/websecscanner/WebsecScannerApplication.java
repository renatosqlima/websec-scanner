package com.websecscanner;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class WebsecScannerApplication {

    public static void main(String[] args) {
        SpringApplication.run(WebsecScannerApplication.class, args);
    }
}
