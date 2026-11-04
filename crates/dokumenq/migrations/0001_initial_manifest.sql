-- Initial manifest schema (DESIGN.md §3.2).
-- Timestamps are unix epoch seconds (INTEGER). The migration ledger itself is
-- sqlx's `_sqlx_migrations` table (version + applied_at + checksum), which fills
-- the `schema_migrations (version, applied_at)` role from the design.

CREATE TABLE documents (
    id             TEXT PRIMARY KEY,              -- ULID, minted at authorize time (§4.1)
    app_id         TEXT NOT NULL,
    collection     TEXT,
    owner_subject  TEXT NOT NULL,                 -- opaque subject owned by the calling app (§1)
    filename       TEXT NOT NULL,                 -- sanitized basename (§5.3)
    mime           TEXT NOT NULL,
    size           INTEGER NOT NULL,
    sha256         TEXT NOT NULL,
    home_node      TEXT NOT NULL,                 -- location is metadata (§4.2)
    format_version INTEGER NOT NULL DEFAULT 1,    -- keeps future on-disk migrations possible (§3.2)
    created_at     INTEGER NOT NULL,
    deleted_at     INTEGER                        -- soft delete; bytes GC'd after grace window (§9 Q6)
);

CREATE INDEX idx_documents_app_collection ON documents (app_id, collection);
CREATE INDEX idx_documents_sha ON documents (sha256);

CREATE TABLE object_refs (
    app_id      TEXT NOT NULL,
    document_id TEXT NOT NULL REFERENCES documents (id),
    sha256      TEXT NOT NULL,
    PRIMARY KEY (app_id, document_id)
);

CREATE INDEX idx_object_refs_sha ON object_refs (sha256);

CREATE TABLE app_credentials (
    app_id           TEXT PRIMARY KEY,
    secret_hash      TEXT NOT NULL UNIQUE,        -- SHA-256 of the app secret; never plaintext (§2.3)
    quota_bytes      INTEGER,
    quota_objects    INTEGER,
    max_upload_bytes INTEGER,
    created_at       INTEGER NOT NULL,
    revoked_at       INTEGER                      -- revocation = timestamp; rotation = new + revoke old
);

CREATE TABLE read_grants (
    document_id        TEXT NOT NULL REFERENCES documents (id),
    grantee_subject_tag TEXT NOT NULL,
    permission         TEXT NOT NULL,
    expires_at         INTEGER,
    PRIMARY KEY (document_id, grantee_subject_tag)
);

CREATE TABLE signed_url_nonce (
    jti        TEXT PRIMARY KEY,                  -- single-use signed URLs (optional; off in v1, §9 Q7)
    expires_at INTEGER NOT NULL
);

CREATE INDEX idx_signed_url_nonce_expires ON signed_url_nonce (expires_at);

-- Append-only (AGENTS.md): INSERT only — no code path may UPDATE or DELETE
-- these rows. Rows outlive documents, hence no FK (§3.2).
CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          INTEGER NOT NULL,
    app_id      TEXT,
    subject_tag TEXT,
    action      TEXT NOT NULL,
    document_id TEXT,
    node        TEXT NOT NULL,
    ip          TEXT,
    result      TEXT NOT NULL
);

CREATE INDEX idx_audit_ts ON audit_log (ts);
