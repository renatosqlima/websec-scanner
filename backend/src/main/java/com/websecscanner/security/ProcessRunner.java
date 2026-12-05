package com.websecscanner.security;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The only way to run external tools. Uses {@link ProcessBuilder} with an argument list (never a
 * shell), a clean environment (the app's secrets are not inherited), stdin closed, a mandatory
 * timeout and an output limit. On timeout or overflow the whole process tree is killed with
 * {@code destroyForcibly()}.
 */
@Component
public class ProcessRunner {

    static final String SAFE_PATH = "/usr/local/bin:/usr/bin:/bin";
    private static final Duration READER_JOIN_TIMEOUT = Duration.ofSeconds(5);
    private static final Logger log = LoggerFactory.getLogger(ProcessRunner.class);

    public ProcessResult run(ProcessSpec spec) throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder(spec.command())
                .directory(spec.workingDirectory().toFile());
        Map<String, String> env = builder.environment();
        env.clear();
        env.put("PATH", SAFE_PATH);
        env.put("HOME", spec.workingDirectory().toString());
        env.put("TMPDIR", spec.workingDirectory().toString());
        env.put("LANG", "C.UTF-8");

        long start = System.nanoTime();
        Process process = builder.start();
        process.getOutputStream().close();

        AtomicBoolean limitExceeded = new AtomicBoolean();
        Runnable onLimit = () -> {
            limitExceeded.set(true);
            killTree(process);
        };
        BoundedReader stdout = new BoundedReader(process.getInputStream(), spec.maxOutputBytes(), onLimit);
        BoundedReader stderr = new BoundedReader(process.getErrorStream(), spec.maxOutputBytes(), onLimit);
        Thread stdoutThread = Thread.ofVirtual().start(stdout);
        Thread stderrThread = Thread.ofVirtual().start(stderr);

        boolean timedOut = false;
        try {
            if (!process.waitFor(spec.timeout().toMillis(), TimeUnit.MILLISECONDS)) {
                timedOut = true;
                killTree(process);
                process.waitFor();
            }
        } catch (InterruptedException e) {
            killTree(process);
            throw e;
        }
        stdoutThread.join(READER_JOIN_TIMEOUT);
        stderrThread.join(READER_JOIN_TIMEOUT);

        Duration elapsed = Duration.ofNanos(System.nanoTime() - start);
        ProcessResult result = new ProcessResult(
                process.exitValue(),
                stdout.text(),
                stderr.text(),
                timedOut,
                limitExceeded.get(),
                elapsed);
        // Only the executable name: arguments may carry target data.
        log.info("Process {} finished: exit={} timedOut={} outputLimitExceeded={} elapsedMs={}",
                spec.command().getFirst(), result.exitCode(), timedOut, limitExceeded.get(),
                elapsed.toMillis());
        return result;
    }

    private static void killTree(Process process) {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
    }

    /** Drains a stream, keeping at most {@code limit} bytes; calls {@code onLimit} once if exceeded. */
    private static final class BoundedReader implements Runnable {

        private final InputStream in;
        private final int limit;
        private final Runnable onLimit;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

        BoundedReader(InputStream in, int limit, Runnable onLimit) {
            this.in = in;
            this.limit = limit;
            this.onLimit = onLimit;
        }

        @Override
        public void run() {
            byte[] chunk = new byte[8192];
            try (in) {
                int read;
                while ((read = in.read(chunk)) != -1) {
                    int room = limit - buffer.size();
                    if (read > room) {
                        buffer.write(chunk, 0, room);
                        onLimit.run();
                        return;
                    }
                    buffer.write(chunk, 0, read);
                }
            } catch (IOException e) {
                // Stream closed because the process was killed: keep what was read.
            }
        }

        synchronized String text() {
            return buffer.toString(StandardCharsets.UTF_8);
        }
    }
}
