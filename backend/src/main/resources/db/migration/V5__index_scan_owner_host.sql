-- Comparison with the previous scan of the same site and the grade history look scans up by owner + host.
CREATE INDEX idx_scan_owner_host_created ON scan (owner_id, host, created_at DESC) WHERE owner_id IS NOT NULL;
