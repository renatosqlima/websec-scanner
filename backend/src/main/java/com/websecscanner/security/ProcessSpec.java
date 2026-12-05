package com.websecscanner.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * An external command for {@link ProcessRunner}. Arguments are passed as a list straight to the
 * OS, never through a shell.
 *
 * @param command executable followed by its arguments
 * @param workingDirectory per-scan temporary directory (see {@link ScanWorkspace})
 * @param timeout mandatory; the process tree is killed when it expires
 * @param maxOutputBytes limit for stdout and for stderr; the process is killed if it goes over
 */
public record ProcessSpec(
        List<String> command, Path workingDirectory, Duration timeout, int maxOutputBytes) {

    public static final Duration MAX_TIMEOUT = Duration.ofMinutes(30);

    public ProcessSpec {
        Objects.requireNonNull(command, "command");
        Objects.requireNonNull(workingDirectory, "workingDirectory");
        Objects.requireNonNull(timeout, "timeout");
        command = List.copyOf(command);
        if (command.isEmpty() || command.getFirst().isBlank()) {
            throw new IllegalArgumentException("command must start with an executable");
        }
        if (command.stream().anyMatch(arg -> arg.indexOf('\0') >= 0)) {
            throw new IllegalArgumentException("arguments must not contain NUL");
        }
        if (!Files.isDirectory(workingDirectory)) {
            throw new IllegalArgumentException("workingDirectory must be an existing directory");
        }
        if (timeout.isNegative() || timeout.isZero() || timeout.compareTo(MAX_TIMEOUT) > 0) {
            throw new IllegalArgumentException("timeout must be between 0 and " + MAX_TIMEOUT);
        }
        if (maxOutputBytes <= 0) {
            throw new IllegalArgumentException("maxOutputBytes must be positive");
        }
    }
}
