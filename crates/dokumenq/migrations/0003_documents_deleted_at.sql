-- GC sweep index (R6-B3; DESIGN.md §3.2 refcounted GC, §9 Q6 grace window):
-- both sweep queries (list_expired_soft_deleted, count_expired_soft_deleted)
-- filter and sort on documents.deleted_at; without this index every run
-- full-scans the manifest's hottest table, and soft-deleted rows accumulate
-- between sweeps, so the scan grows monotonically with the table. Partial —
-- live rows never enter it, so it stays small as documents grows.

CREATE INDEX idx_documents_deleted_at ON documents (deleted_at)
    WHERE deleted_at IS NOT NULL;
