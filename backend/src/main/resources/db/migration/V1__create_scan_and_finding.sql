-- Scans and their findings. owner_id has no FK yet: the app_user table arrives with login (Phase 2).
CREATE TABLE scan (
    id            UUID PRIMARY KEY,
    owner_id      UUID,
    url           VARCHAR(2048) NOT NULL,
    host          VARCHAR(253)  NOT NULL,
    type          VARCHAR(16)   NOT NULL CHECK (type IN ('PASSIVE', 'ACTIVE')),
    status        VARCHAR(16)   NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')),
    score         SMALLINT CHECK (score BETWEEN 0 AND 100),
    grade         CHAR(1) CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
    module_errors JSONB         NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ   NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ
);

CREATE INDEX idx_scan_owner_created ON scan (owner_id, created_at DESC) WHERE owner_id IS NOT NULL;
CREATE INDEX idx_scan_expires_at ON scan (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE finding (
    id             UUID PRIMARY KEY,
    scan_id        UUID         NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    module         VARCHAR(64)  NOT NULL,
    check_id       VARCHAR(128) NOT NULL,
    severity       VARCHAR(16)  NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    owasp_category VARCHAR(16),
    evidence       JSONB        NOT NULL DEFAULT '{}'::jsonb,
    fingerprint    VARCHAR(128) NOT NULL,
    CONSTRAINT uq_finding_scan_fingerprint UNIQUE (scan_id, fingerprint)
);

CREATE INDEX idx_finding_scan ON finding (scan_id);
