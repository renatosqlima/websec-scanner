package com.websecscanner.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ScanWorkspaceTest {

    @TempDir
    Path outside;

    @Test
    void createsPrivateDirectoryAndDeletesEverythingOnClose() throws Exception {
        Path dir;
        try (ScanWorkspace workspace = ScanWorkspace.create(UUID.randomUUID())) {
            dir = workspace.dir();
            assertThat(dir).isDirectory();
            if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
                assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)))
                        .isEqualTo("rwx------");
            }
            Files.createDirectories(dir.resolve("a/b"));
            Files.writeString(dir.resolve("a/b/report.json"), "{}");
        }
        assertThat(dir).doesNotExist();
    }

    @Test
    void removesSymlinksWithoutFollowingThem() throws Exception {
        Path precious = Files.writeString(outside.resolve("precious.txt"), "keep me");
        Path dir;
        try (ScanWorkspace workspace = ScanWorkspace.create(UUID.randomUUID())) {
            dir = workspace.dir();
            Files.createSymbolicLink(dir.resolve("link-to-file"), precious);
            Files.createSymbolicLink(dir.resolve("link-to-dir"), outside);
        }
        assertThat(dir).doesNotExist();
        assertThat(precious).hasContent("keep me");
    }
}
