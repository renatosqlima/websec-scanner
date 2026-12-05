package com.websecscanner.scan;

import jakarta.validation.Valid;
import java.net.URI;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/scans")
@Profile("api")
public class ScanController {

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    /** Queues an anonymous passive scan. Returns 202 with the scan; poll GET /api/scans/{id}. */
    @PostMapping
    public ResponseEntity<ScanResponse> create(@Valid @RequestBody CreateScanRequest request) {
        ScanResponse scan = scanService.createAnonymous(request);
        return ResponseEntity.accepted().location(URI.create("/api/scans/" + scan.id())).body(scan);
    }

    @GetMapping("/{id}")
    public ScanResponse get(@PathVariable UUID id) {
        return scanService.getAnonymous(id);
    }
}
