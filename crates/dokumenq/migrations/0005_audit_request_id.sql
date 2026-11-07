-- Audit request correlation (DESIGN.md §5.5, §6): `request_id` (ULID, also
-- returned as `X-Request-Id`) ties every audit row to the HTTP request that
-- produced it, so service rows join with nginx and operator tooling during
-- incident response. Nullable: background rows (the GC sweep) have no
-- request. The column is ADD-only — the table is append-only, no row is
-- ever rewritten (AGENTS.md).

ALTER TABLE audit_log ADD COLUMN request_id TEXT;
