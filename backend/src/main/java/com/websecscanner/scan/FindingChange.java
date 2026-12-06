package com.websecscanner.scan;

/** What happened to a finding since the previous scan of the same site. */
public enum FindingChange {
    /** Not in the previous scan. */
    NEW,
    /** Also in the previous scan. */
    PERSISTENT,
    /** In the previous scan, gone now. */
    FIXED
}
