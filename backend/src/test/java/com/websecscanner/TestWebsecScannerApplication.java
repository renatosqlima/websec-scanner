package com.websecscanner;

import org.springframework.boot.SpringApplication;

public class TestWebsecScannerApplication {

	public static void main(String[] args) {
		SpringApplication.from(WebsecScannerApplication::main).with(TestcontainersConfiguration.class).run(args);
	}

}
