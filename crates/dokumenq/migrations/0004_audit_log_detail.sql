-- Purge-object audit correlation (R6-A3; DESIGN.md §5.5): a `gc.object.purge`
-- row permanently destroys bytes, so the audit trail must identify WHICH
-- content-addressed object it attempted — without the sha a purge of X is
-- indistinguishable from a purge of Y. Nullable `detail`: rows that carry no
-- per-object detail stay NULL (the column is ADD-only; the table is
-- append-only, so no row is ever rewritten).

ALTER TABLE audit_log ADD COLUMN detail TEXT;
