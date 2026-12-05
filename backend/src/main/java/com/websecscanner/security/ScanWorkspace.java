package com.websecscanner.security;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.UUID;

/**
 * Private temporary directory for one scan's external tools. Deleted, with everything in it, on
 * {@link #close()}. Symbolic links are removed, never followed.
 */
public final class ScanWorkspace implements AutoCloseable {

    private final Path dir;

    private ScanWorkspace(Path dir) {
        this.dir = dir;
    }

    public static ScanWorkspace create(UUID scanId) throws IOException {
        String prefix = "websec-scan-" + scanId + "-";
        Path dir = Files.getFileStore(Path.of(System.getProperty("java.io.tmpdir")))
                        .supportsFileAttributeView("posix")
                ? Files.createTempDirectory(prefix,
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
                : Files.createTempDirectory(prefix);
        return new ScanWorkspace(dir);
    }

    public Path dir() {
        return dir;
    }

    @Override
    public void close() throws IOException {
        if (!Files.exists(dir)) {
            return;
        }
        // walkFileTree does not follow links: a link is visited as a file and deleted itself.
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.delete(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path d, IOException exc) throws IOException {
                if (exc != null) {
                    throw exc;
                }
                Files.delete(d);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
