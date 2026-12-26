-- VaultBackup schema. It follows the logical data model of A3 (Figure 3):
-- 12 tables, UUID keys, chunk bytes outside the database.

CREATE TABLE accounts (
    account_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL UNIQUE,
    full_name     TEXT NOT NULL,
    password_hash TEXT NOT NULL,                       -- Argon2id, never the password
    role          TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
    department    TEXT NOT NULL DEFAULT '',
    office_name   TEXT,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,                   -- SHA-256 of the cookie value
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE api_tokens (
    token_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   UUID NOT NULL REFERENCES accounts ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,                 -- SHA-256 of the token vbtool sends
    expires_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE repositories (
    repository_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id      UUID NOT NULL REFERENCES accounts,
    name          TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_id, name)
);

CREATE TABLE snapshots (
    snapshot_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id UUID NOT NULL REFERENCES repositories ON DELETE CASCADE,
    created_by    UUID NOT NULL REFERENCES accounts,
    number        INTEGER NOT NULL,
    source        TEXT NOT NULL CHECK (source IN ('WEB', 'VBTOOL')),
    status        TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),
    zip_size      BIGINT NOT NULL DEFAULT 0,
    logical_size  BIGINT NOT NULL DEFAULT 0,
    physical_size BIGINT NOT NULL DEFAULT 0,          -- bytes of new chunks
    file_count    INTEGER NOT NULL DEFAULT 0,
    error         TEXT,
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at  TIMESTAMPTZ,
    UNIQUE (repository_id, number)
);

CREATE TABLE chunks (
    chunk_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    repository_id UUID NOT NULL REFERENCES repositories ON DELETE CASCADE,
    sha256        BYTEA NOT NULL,                      -- bytes are in the chunk store at <repository_id>/<sha256>
    size          INTEGER NOT NULL,
    entropy       REAL NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (repository_id, sha256)                     -- deduplication inside one repository (AD3)
);

CREATE TABLE file_entries (
    file_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id UUID NOT NULL REFERENCES snapshots ON DELETE CASCADE,
    path        TEXT NOT NULL,
    size        BIGINT NOT NULL,
    sha256      BYTEA NOT NULL,
    UNIQUE (snapshot_id, path)
);

CREATE TABLE file_chunks (
    file_id  UUID NOT NULL REFERENCES file_entries ON DELETE CASCADE,
    position INTEGER NOT NULL,
    chunk_id UUID NOT NULL REFERENCES chunks,
    PRIMARY KEY (file_id, position)
);

CREATE TABLE detection_models (
    model_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    version    TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    trained_at DATE,
    UNIQUE (version, sha256)
);

CREATE TABLE risk_assessments (
    assessment_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_id       UUID NOT NULL UNIQUE REFERENCES snapshots ON DELETE CASCADE,
    model_id          UUID REFERENCES detection_models,
    clean_snapshot_id UUID REFERENCES snapshots ON DELETE SET NULL,
    label             TEXT NOT NULL CHECK (label IN ('CLEAN', 'SUSPICIOUS', 'NOT_SCORED')),
    score             REAL NOT NULL DEFAULT 0,
    note              TEXT NOT NULL DEFAULT '',
    feedback          TEXT CHECK (feedback IN ('false_alarm', 'confirmed')),
    feedback_at       TIMESTAMPTZ,
    scored_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE risk_reasons (
    reason_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id UUID NOT NULL REFERENCES risk_assessments ON DELETE CASCADE,
    position      INTEGER NOT NULL,
    feature       TEXT NOT NULL,
    value         REAL NOT NULL
);

CREATE TABLE restore_requests (
    restore_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id      UUID NOT NULL REFERENCES file_entries ON DELETE CASCADE,
    requested_by UUID NOT NULL REFERENCES accounts,
    status       TEXT NOT NULL CHECK (status IN ('OK', 'ERROR')),
    error        TEXT,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX snapshots_repo_number ON snapshots (repository_id, number DESC);
CREATE INDEX file_entries_snapshot ON file_entries (snapshot_id);
CREATE INDEX repositories_owner ON repositories (owner_id);
