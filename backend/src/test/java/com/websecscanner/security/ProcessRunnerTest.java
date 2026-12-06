package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Uses basic POSIX commands only; scanner tools are never executed in unit tests. */
class ProcessRunnerTest {

    @TempDir
    Path dir;

    private final ProcessRunner runner = new ProcessRunner();

    private ProcessSpec spec(Duration timeout, int maxOutput, String... command) {
        return new ProcessSpec(List.of(command), dir, timeout, maxOutput);
    }

    @Test
    void capturesStdoutAndExitCode() throws Exception {
        ProcessResult result = runner.run(spec(Duration.ofSeconds(10), 1024, "echo", "olá", "mundo"));

        assertThat(result.succeeded()).isTrue();
        assertThat(result.stdout()).isEqualTo("olá mundo\n");
    }

    @Test
    void argumentsAreNotInterpretedByAShell() throws Exception {
        ProcessResult result = runner.run(spec(Duration.ofSeconds(10), 1024,
                "echo", "$(id)", "; rm -rf /tmp/x", "`whoami`", "&&", "|"));

        assertThat(result.stdout()).isEqualTo("$(id) ; rm -rf /tmp/x `whoami` && |\n");
    }

    @Test
    void reportsNonZeroExit() throws Exception {
        ProcessResult result = runner.run(spec(Duration.ofSeconds(10), 1024, "ls", "/nao/existe"));

        assertThat(result.exitCode()).isNotZero();
        assertThat(result.succeeded()).isFalse();
        assertThat(result.stderr()).isNotEmpty();
    }

    @Test
    void killsProcessOnTimeout() throws Exception {
        ProcessResult result = runner.run(spec(Duration.ofMillis(300), 1024, "sleep", "30"));

        assertThat(result.timedOut()).isTrue();
        assertThat(result.succeeded()).isFalse();
        assertThat(result.elapsed()).isLessThan(Duration.ofSeconds(10));
    }

    @Test
    void killsProcessWhenTheCallerIsInterrupted() throws Exception {
        var error = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        Thread caller = Thread.ofVirtual().start(() -> {
            try {
                runner.run(spec(Duration.ofSeconds(30), 1024, "sleep", "30"));
            } catch (Exception e) {
                error.set(e);
            }
        });
        Thread.sleep(300);
        caller.interrupt(); // what the scan's global timeout does
        caller.join(Duration.ofSeconds(10));

        assertThat(caller.isAlive()).isFalse();
        assertThat(error.get()).isInstanceOf(InterruptedException.class);
        assertThat(ProcessHandle.current().descendants().noneMatch(p -> p.info().command().orElse("").endsWith("sleep")))
                .isTrue();
    }

    @Test
    void killsProcessWhenOutputExceedsLimit() throws Exception {
        ProcessResult result = runner.run(spec(Duration.ofSeconds(20), 4096, "yes"));

        assertThat(result.outputLimitExceeded()).isTrue();
        assertThat(result.succeeded()).isFalse();
        assertThat(result.stdout()).hasSize(4096);
    }

    @Test
    void doesNotLeakTheAppEnvironment() throws Exception {
        ProcessResult result = runner.run(spec(Duration.ofSeconds(10), 8192, "env"));

        assertThat(result.stdout().lines().map(line -> line.substring(0, line.indexOf('='))))
                .containsExactlyInAnyOrder("PATH", "HOME", "TMPDIR", "LANG");
        assertThat(result.stdout()).contains("PATH=" + ProcessRunner.SAFE_PATH);
    }

    @Test
    void runsInTheGivenDirectoryWithClosedStdin() throws Exception {
        ProcessResult pwd = runner.run(spec(Duration.ofSeconds(10), 1024, "pwd"));
        assertThat(Path.of(pwd.stdout().strip()).toRealPath()).isEqualTo(dir.toRealPath());

        ProcessResult cat = runner.run(spec(Duration.ofSeconds(5), 1024, "cat"));
        assertThat(cat.timedOut()).isFalse();
        assertThat(cat.stdout()).isEmpty();
    }

    @Test
    void specRejectsUnsafeInput() {
        assertThatThrownBy(() -> spec(Duration.ofSeconds(1), 1024)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> spec(Duration.ofSeconds(1), 1024, "echo", "a\0b"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> spec(Duration.ZERO, 1024, "echo")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> spec(Duration.ofMinutes(31), 1024, "echo"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> spec(Duration.ofSeconds(1), 0, "echo")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ProcessSpec(List.of("echo"), dir.resolve("nao-existe"), Duration.ofSeconds(1), 1))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
