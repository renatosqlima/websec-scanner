-- Users who log in with GitHub or Google. One row per provider account.
CREATE TABLE app_user (
    id          UUID PRIMARY KEY,
    provider    VARCHAR(16)  NOT NULL CHECK (provider IN ('GITHUB', 'GOOGLE')),
    provider_id VARCHAR(128) NOT NULL,
    email       VARCHAR(320),
    name        VARCHAR(255),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_app_user_provider UNIQUE (provider, provider_id)
);

ALTER TABLE scan
    ADD CONSTRAINT fk_scan_owner FOREIGN KEY (owner_id) REFERENCES app_user (id) ON DELETE CASCADE;
