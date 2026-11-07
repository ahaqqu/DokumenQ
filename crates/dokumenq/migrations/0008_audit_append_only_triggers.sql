-- Audit append-only enforced by construction (DESIGN.md §5.5, amendment 1
-- #7; AGENTS.md): no code path may mutate or delete audit_log, so the
-- database itself refuses UPDATE and DELETE with RAISE(ABORT). Retention is
-- ≥ 1 year — rows are never purged in v1 (§5.5); a future purge, if ever
-- required, is an explicit runbook that detaches a whole partition, never a
-- row-level delete in the live table.
--
-- The triggers are the construction-level guarantee: even a bug, an ops
-- one-liner, or a future code change cannot rewrite history — every attempt
-- aborts the statement and the surrounding transaction.

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
