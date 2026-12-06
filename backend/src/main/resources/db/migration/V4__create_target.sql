-- Hosts a user registered and (maybe) proved to own. Verification is per exact host.
CREATE TABLE target (
    id                  UUID PRIMARY KEY,
    owner_id            UUID         NOT NULL REFERENCES app_user (id) ON DELETE CASCADE,
    host                VARCHAR(253) NOT NULL,
    verification_token  VARCHAR(64)  NOT NULL,
    verification_method VARCHAR(16) CHECK (verification_method IN ('DNS_TXT', 'WELL_KNOWN_FILE')),
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_target_owner_host UNIQUE (owner_id, host)
);

CREATE INDEX idx_target_owner_created ON target (owner_id, created_at DESC);
