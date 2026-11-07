-- Quota reservations (DESIGN.md §2.3, §3.2 — A7 semantics): the
-- check-then-commit overshoot fix. /v1/authorize (signed PUT intent) and
-- PUT /v1/documents reserve the declared bytes before any body flows; the
-- commit transaction settles (deletes) the reservation and re-checks the
-- quota under the write lock, so concurrent uploads cannot overshoot the
-- limit between check and commit. Expired rows are released by GC (the
-- reserve path and the admin sweep both reap them, §3.2).
--
-- One row per in-flight upload: doc_id is the §4.1 ULID minted at
-- authorize time (or by the app-token upload), so the settle is a
-- primary-key delete inside the commit transaction — never a scan.

CREATE TABLE quota_reservations (
    doc_id     TEXT PRIMARY KEY,             -- the in-flight document (§4.1 ULID)
    app_id     TEXT NOT NULL,
    bytes      INTEGER NOT NULL,             -- reserved logical bytes (§2.3: live bytes, not deduped disk)
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL              -- released by GC once past this
);

CREATE INDEX idx_quota_reservations_app ON quota_reservations (app_id, expires_at);
