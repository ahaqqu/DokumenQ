-- App policy columns (DESIGN.md §2.3, §2.6, §5.4 — the M1 registration
-- surface): the per-app CORS allowlist (browser transfer, Mode B) and the
-- at-rest data class (identity apps require the §5.4 LUKS attestation).
-- Quota columns (quota_bytes, quota_objects, max_upload_bytes) exist since
-- migration 0001.

ALTER TABLE app_credentials ADD COLUMN allowed_origins TEXT NOT NULL DEFAULT '[]';

ALTER TABLE app_credentials ADD COLUMN data_class TEXT NOT NULL DEFAULT 'general'
    CHECK (data_class IN ('general', 'identity'));
