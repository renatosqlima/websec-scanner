package com.websecscanner.scan;

import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.media.Schema.RequiredMode;

/** Where one scanner module is in a running scan. */
public record ModuleProgress(
        @Schema(requiredMode = RequiredMode.REQUIRED) String id,
        @Schema(requiredMode = RequiredMode.REQUIRED) State state) {

    public enum State {
        PENDING, RUNNING, DONE, FAILED
    }
}
