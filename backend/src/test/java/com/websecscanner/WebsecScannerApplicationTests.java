package com.websecscanner;

import static org.assertj.core.api.Assertions.assertThat;

import com.websecscanner.scan.ScanQueues;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.rabbit.core.RabbitAdmin;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;

/** Boots the all-in-one mode (api + worker) against real Postgres and RabbitMQ. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = {"scanner.turnstile.site-key=site", "scanner.turnstile.secret-key=secret"})
@AutoConfigureMockMvc
@ActiveProfiles({"api", "worker"})
class WebsecScannerApplicationTests {

    @Autowired
    MockMvcTester mvc;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    RabbitAdmin rabbitAdmin;

    @Test
    void healthIsUpAndHidesDetails() {
        var body = assertThat(mvc.get().uri("/actuator/health")).hasStatusOk().bodyJson();
        body.extractingPath("$.status").isEqualTo("UP");
        body.doesNotHavePath("$.components");
        body.doesNotHavePath("$.details");
    }

    @Test
    void onlyHealthEndpointIsExposed() {
        assertThat(mvc.get().uri("/actuator/env")).hasStatus4xxClientError();
    }

    @Test
    void flywayCreatesScanAndFindingTables() {
        var tables = jdbc.queryForList(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
                String.class);
        assertThat(tables).contains("scan", "finding");
    }

    @Test
    void scanQueuesAreDeclaredAtStartup() {
        assertThat(rabbitAdmin.getQueueInfo(ScanQueues.SCAN_REQUESTED)).isNotNull();
        assertThat(rabbitAdmin.getQueueInfo(ScanQueues.SCAN_REQUESTED_DLQ)).isNotNull();
    }
}
