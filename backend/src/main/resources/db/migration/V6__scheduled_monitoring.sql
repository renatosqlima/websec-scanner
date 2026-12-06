-- Weekly monitoring of a verified site: which scan type to run and when the next one is due.
ALTER TABLE target ADD COLUMN monitor_type VARCHAR(16) CHECK (monitor_type IN ('PASSIVE', 'ACTIVE'));
ALTER TABLE target ADD COLUMN next_scan_at TIMESTAMPTZ;
CREATE INDEX idx_target_next_scan ON target (next_scan_at) WHERE next_scan_at IS NOT NULL;

-- Scans started by the monitoring schedule instead of by the user.
ALTER TABLE scan ADD COLUMN scheduled BOOLEAN NOT NULL DEFAULT false;
