-- Write-time raw-vs-tag subject disambiguation (DESIGN.md §3.2, §2.4; the
-- R3-A1 adjudication of issue #5 recorded on PR #8): `owner_subject` stores
-- either the app's raw opaque subject (§1/§3.2 — app-token uploads) or its
-- derived subject_tag (§2.4 — the signed-URL byte path keeps raw subjects
-- out of URLs). `subject_kind` names which shape a row carries, so read-time
-- matching (list `subject` filter, audit-tag derivation) is an exact
-- kind+value pair, never a shape guess: a raw subject that mimics the tag's
-- hex shape can no longer alias tag rows.
--
-- Backfill: every row written before this migration was written by the
-- signed-URL byte path, which only ever had the subject_tag (§2.4) — the
-- constant DEFAULT encodes that fact for existing rows in the same ALTER.
-- The CHECK pins the value set; the Rust writer is a two-variant enum
-- (crate::manifest::SubjectKind).

ALTER TABLE documents ADD COLUMN subject_kind TEXT NOT NULL
    DEFAULT 'subject_tag'
    CHECK (subject_kind IN ('raw', 'subject_tag'));

CREATE INDEX idx_documents_app_subject_kind ON documents (app_id, subject_kind, owner_subject);
