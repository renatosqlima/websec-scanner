package com.websecscanner;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * CLAUDE.md rule 5: every endpoint needs a test proving user A cannot reach user B's data. This
 * test lists the API and fails when an endpoint appears that is not below; add it here only after
 * writing its isolation test (or stating why it holds no user data).
 */
@SpringBootTest(properties = {"scanner.turnstile.enabled=false"})
@ActiveProfiles("api")
@Import(TestcontainersConfiguration.class)
class ApiEndpointInventoryTest {

    /** Endpoint → where its isolation is tested. */
    static final Set<String> COVERED = Set.of(
            "GET /api/config",                 // public settings, no user data
            "GET /api/auth/providers",         // public settings, no user data
            "GET /api/me",                     // AuthIntegrationTest: only the caller's own user
            "POST /api/scans",                 // ScanIsolationIntegrationTest
            "GET /api/scans",                  // ScanIsolationIntegrationTest
            "GET /api/scans/{id}",             // ScanIsolationIntegrationTest, ScanFlowIntegrationTest
            "GET /api/scans/{id}/report.pdf",  // ScanIsolationIntegrationTest
            "GET /api/scans/{id}/events",      // ScanIsolationIntegrationTest
            "GET /api/targets",                // TargetIntegrationTest
            "POST /api/targets",               // TargetIntegrationTest
            "GET /api/targets/{id}",           // TargetIntegrationTest
            "POST /api/targets/{id}/verify",   // TargetIntegrationTest
            "PUT /api/targets/{id}/monitoring", // MonitoringIntegrationTest
            "DELETE /api/targets/{id}");       // TargetIntegrationTest

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping mapping;

    @Test
    void everyApiEndpointHasAnIsolationTest() {
        Set<String> endpoints = new TreeSet<>();
        mapping.getHandlerMethods().keySet().forEach(info -> info.getPatternValues().stream()
                .filter(p -> p.startsWith("/api/"))
                .forEach(p -> info.getMethodsCondition().getMethods()
                        .forEach(m -> endpoints.add(m.name() + " " + p))));

        assertThat(endpoints).containsExactlyInAnyOrderElementsOf(COVERED);
    }
}
