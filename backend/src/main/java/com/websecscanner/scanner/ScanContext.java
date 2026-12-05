package com.websecscanner.scanner;

import com.websecscanner.scan.ScanType;
import com.websecscanner.security.ValidatedTarget;
import java.util.UUID;

/**
 * What a module receives. The target was validated by the TargetGuard in the worker, right before
 * the scan started.
 *
 * @param page the target's page, fetched once and shared by the modules
 */
public record ScanContext(UUID scanId, ScanType type, ValidatedTarget target, TargetPage page) {
}
