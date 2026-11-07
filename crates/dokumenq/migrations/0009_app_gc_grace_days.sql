-- Per-app GC grace override (DESIGN.md §3.2, §9.1.9): the default
-- soft-delete → hard-delete window is DOKUMENQ_GC_GRACE_DAYS (global,
-- > 0); an app may override it per credential — including 0, the RumaQ
-- vault contract ("hard delete removes object AND metadata", #388), which
-- the global knob deliberately forbids. NULL = inherit the global window.
-- The tombstone/audit rules are unaffected: hard-deleted documents keep
-- their audit rows, and the GC's per-row cutoff is re-checked at collect
-- time (the dual-immunity predicate, per candidate).
ALTER TABLE app_credentials ADD COLUMN gc_grace_days INTEGER;
