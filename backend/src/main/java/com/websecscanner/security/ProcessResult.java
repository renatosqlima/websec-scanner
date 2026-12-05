package com.websecscanner.security;

import java.time.Duration;

/**
 * Outcome of a {@link ProcessRunner} execution.
 *
 * @param exitCode process exit code; meaningless when the process was killed
 * @param timedOut killed because the timeout expired
 * @param outputLimitExceeded killed because stdout or stderr went over the limit
 */
public record ProcessResult(
        int exitCode,
        String stdout,
        String stderr,
        boolean timedOut,
        boolean outputLimitExceeded,
        Duration elapsed) {

    public boolean succeeded() {
        return exitCode == 0 && !timedOut && !outputLimitExceeded;
    }
}
