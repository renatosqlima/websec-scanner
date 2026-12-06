package com.websecscanner.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

class ScanProgressHubTest {

    private final ScanProgressHub hub = new ScanProgressHub();

    private static ScanResponse scan(UUID id, ScanStatus status) {
        return new ScanResponse(id, "https://exemplo.com/", "exemplo.com", ScanType.PASSIVE, status, null, null,
                Map.of(), Instant.now(), null, null, null, false, false, List.of(), null);
    }

    @Test
    void streamOfAFinishedScanIsNotKeptOpen() {
        hub.subscribe(scan(UUID.randomUUID(), ScanStatus.COMPLETED));

        assertThat(hub.openStreams()).isZero();
    }

    @Test
    void snapshotsAreRememberedForLateSubscribers() {
        UUID id = UUID.randomUUID();
        List<ModuleProgress> modules = List.of(new ModuleProgress("headers", ModuleProgress.State.DONE));
        hub.onProgress(new ScanProgressMessage(id, ScanStatus.RUNNING, modules));

        assertThat(hub.latest(id)).hasValueSatisfying(m -> assertThat(m.modules()).isEqualTo(modules));
        hub.subscribe(scan(id, ScanStatus.RUNNING));
        assertThat(hub.openStreams()).isEqualTo(1);
    }

    @Test
    void streamsPerScanAreCapped() {
        UUID id = UUID.randomUUID();
        List<SseEmitter> open = new ArrayList<>();
        for (int i = 0; i < ScanProgressHub.MAX_STREAMS_PER_SCAN; i++) {
            open.add(hub.subscribe(scan(id, ScanStatus.RUNNING)));
        }

        assertThatThrownBy(() -> hub.subscribe(scan(id, ScanStatus.RUNNING)))
                .isInstanceOf(TooManyStreamsException.class);
        assertThat(hub.openStreams()).isEqualTo(ScanProgressHub.MAX_STREAMS_PER_SCAN);
        // Another scan still gets its stream.
        hub.subscribe(scan(UUID.randomUUID(), ScanStatus.PENDING));
        assertThat(hub.openStreams()).isEqualTo(ScanProgressHub.MAX_STREAMS_PER_SCAN + 1);
    }
}
