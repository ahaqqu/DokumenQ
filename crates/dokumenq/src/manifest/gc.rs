//! The GC sweep's store surface (DESIGN.md §3.2 refcounted GC, §3.3, §9 Q6):
//! expired-tombstone listing under the §7.3 `DOKUMENQ_GC_GRACE_DAYS` window
//! with its §9.1.9 per-app override, the dual-immunity hard delete
//! ([`Store::collect_document`]), and the storage anti-join
//! ([`Store::sha_is_referenced`], [`Store::unreferenced_objects`]) that keys
//! byte reclamation. Split out of `manifest.rs` (issue #29, the
//! byte_endpoints file-split precedent): pure code movement, every item
//! still reachable at `crate::manifest::*` via the parent's re-exports.

use sqlx::{FromRow, Row};

use super::audit::AuditEntry;
use super::{Store, StoreError};
use crate::util;

/// One soft-deleted document past the §9 Q6 grace window, queued for
/// collection by the GC sweep (§3.2 refcounted GC). Carries exactly what the
/// collector consumes: the row to remove (id) and the §5.5 audit context
/// (app_id, owner_subject + subject_kind for the kind-exact tag derivation —
/// raw subjects never enter audit rows). `deleted_at` is the grace anchor,
/// carried for the sweep's boundary contract and diagnostics. Byte
/// reclamation is NOT keyed on this row — it runs afterwards against a fresh
/// storage-listing anti-join (§3.2), so no sha rides here.
#[derive(Debug, Clone, FromRow)]
pub struct GcCandidate {
    pub id: String,
    pub app_id: String,
    pub owner_subject: String,
    pub subject_kind: String,
    pub deleted_at: i64,
    /// §3.2/§9.1.9: the app's grace override as stored (`None` = inherit
    /// the global window). The sweep derives each candidate's effective
    /// cutoff from it — the collect predicate re-checks per candidate.
    pub gc_grace_days: Option<i64>,
}

impl Store {
    /// Lists soft-deleted documents past the GC grace window (§9 Q6, §7.3
    /// `DOKUMENQ_GC_GRACE_DAYS`), oldest deletion first — the grace window's
    /// anchor is `deleted_at` (the §6 DELETE timestamp), so a document is
    /// collectible exactly when `deleted_at <= cutoff`. Ordered deterministically
    /// by `(deleted_at, id)` so a bounded sweep makes monotonic progress and
    /// re-runs are resumable; at most `limit` rows are returned (the sweep's
    /// per-run bound).
    /// Lists soft-deleted documents whose app's effective grace window has
    /// closed (§9 Q6, §3.2/§9.1.9 per-app override): a row is collectible
    /// exactly when `deleted_at <= now - effective_grace_days * 86_400`,
    /// where the effective grace is the app's `gc_grace_days` override and
    /// the global default otherwise (a credential-less app inherits the
    /// global window). `global_cutoff` is `now - global_days * 86_400` —
    /// precomputed by the caller (which owns the config). Ordered
    /// deterministically by `(deleted_at, id)` so a bounded sweep makes
    /// monotonic progress and re-runs are resumable; at most `limit` rows.
    pub async fn list_expired_soft_deleted(
        &self,
        global_cutoff: i64,
        now: i64,
        limit: i64,
    ) -> Result<Vec<GcCandidate>, StoreError> {
        Ok(sqlx::query_as::<_, GcCandidate>(
            "SELECT d.id, d.app_id, d.owner_subject, d.subject_kind, d.deleted_at,
                    a.gc_grace_days
             FROM documents d
             LEFT JOIN app_credentials a ON a.app_id = d.app_id
             WHERE d.deleted_at IS NOT NULL
               AND d.deleted_at <= CASE
                     WHEN a.gc_grace_days IS NULL THEN ?1
                     ELSE ?2 - a.gc_grace_days * 86400
                   END
             ORDER BY d.deleted_at ASC, d.id ASC
             LIMIT ?3",
        )
        .bind(global_cutoff)
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// How many soft-deleted documents are still past the grace window (§9
    /// Q6). Read-only; the sweep reports it so a bounded run can tell the
    /// operator to re-trigger.
    pub async fn count_expired_soft_deleted(
        &self,
        global_cutoff: i64,
        now: i64,
    ) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM documents d
             LEFT JOIN app_credentials a ON a.app_id = d.app_id
             WHERE d.deleted_at IS NOT NULL
               AND d.deleted_at <= CASE
                     WHEN a.gc_grace_days IS NULL THEN ?1
                     ELSE ?2 - a.gc_grace_days * 86400
                   END",
        )
        .bind(global_cutoff)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<i64, _>("n"))
    }

    /// Hard-deletes one collected document (§3.2 refcounted GC, §9 Q6): the
    /// `object_refs` ref row, any `read_grants` rows (children first — the
    /// FK would otherwise reject the parent delete), and the `documents` row
    /// itself, with the §5.5 audit row in the SAME transaction — the
    /// fail-closed rule §6 pins for DELETE ("audit row written in the same
    /// transaction; audit outlives the document") applies doubly to a
    /// destructive admin op: a collection can never happen unaudited, and
    /// audit rows outlive the removed document row by design (§3.2 no-FK).
    ///
    /// The predicate is the dual immunity invariant, enforced at the layer
    /// that owns the rule (R6-A5, defense-in-depth — no caller can bypass
    /// it by holding a stale candidate list): `deleted_at IS NOT NULL` is
    /// the live-document immunity (a document that is not soft-deleted can
    /// never be hard-deleted here), and `deleted_at <= cutoff` is the §9 Q6
    /// window immunity (the grace window is bound into the store method
    /// itself, not just the caller's candidate query). Returns `false`
    /// (nothing mutated, audit row withheld) when the document row did not
    /// match — a benign race with a concurrent sweep or a candidate still
    /// inside its window.
    pub async fn collect_document(
        &self,
        doc_id: &str,
        cutoff: i64,
        audit: AuditEntry<'_>,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        // Children first (object_refs, read_grants), then the parent row —
        // SQLite checks immediate FK constraints per statement.
        sqlx::query("DELETE FROM object_refs WHERE document_id = ?1")
            .bind(doc_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM read_grants WHERE document_id = ?1")
            .bind(doc_id)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query(
            "DELETE FROM documents WHERE id = ?1 AND deleted_at IS NOT NULL AND deleted_at <= ?2",
        )
        .bind(doc_id)
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            // Tx drops → rollback; nothing was mutated, nothing audited.
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip, result,
                                    detail, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(util::unix_now())
        .bind(audit.app_id)
        .bind(audit.subject_tag)
        .bind(audit.action)
        .bind(audit.document_id)
        .bind(audit.node)
        .bind(audit.ip)
        .bind(audit.result)
        .bind(audit.detail)
        .bind(audit.request_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Whether any row still references a content-addressed object (§3.2):
    /// an `object_refs` row OR a `documents` row carrying the sha. The union
    /// is defensive — record_upload keeps both tables in one transaction,
    /// but the GC's byte-purge decision must hold even if a past-state
    /// inconsistency ever left a document row without its ref row: a purge
    /// that fires while any referencing row survives creates
    /// refs-without-bytes, the one corrupt direction — the byte path answers
    /// those with a hard 500.
    pub async fn sha_is_referenced(&self, sha256: &str) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM object_refs WHERE sha256 = ?1)
                  OR EXISTS (SELECT 1 FROM documents WHERE sha256 = ?1) AS referenced",
        )
        .bind(sha256)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.get::<bool, _>("referenced"))
    }

    /// Filters a storage listing down to unreferenced objects (§3.2
    /// refcounted GC): shas with no `object_refs` row and no `documents` row.
    /// The listed shas go into a per-call temp table on one pooled connection
    /// (one anti-join instead of two indexed probes per object), and the
    /// table is dropped before the connection returns to the pool. The
    /// output is ordered by sha (R6-B2) — contractual, not scan-order luck:
    /// the purge pass and its truncation bounds consume this order, so it
    /// must not rest on the query planner (the temp table's PRIMARY KEY
    /// index makes the sort free).
    pub async fn unreferenced_objects(&self, shas: &[String]) -> Result<Vec<String>, StoreError> {
        if shas.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.pool.acquire().await?;
        sqlx::query("DROP TABLE IF EXISTS temp.gc_listed")
            .execute(&mut *conn)
            .await?;
        sqlx::query("CREATE TEMP TABLE gc_listed (sha TEXT PRIMARY KEY)")
            .execute(&mut *conn)
            .await?;
        // Chunked inserts: a 50k-object listing exceeds SQLite's host
        // parameter limit in one statement.
        const INSERT_CHUNK: usize = 500;
        for chunk in shas.chunks(INSERT_CHUNK) {
            sqlx::QueryBuilder::new("INSERT INTO gc_listed (sha) ")
                .push_values(chunk.iter(), |mut b, sha| {
                    b.push_bind(sha);
                })
                .build()
                .execute(&mut *conn)
                .await?;
        }
        let rows = sqlx::query(
            "SELECT sha FROM gc_listed l
             WHERE NOT EXISTS (SELECT 1 FROM object_refs r WHERE r.sha256 = l.sha)
               AND NOT EXISTS (SELECT 1 FROM documents d WHERE d.sha256 = l.sha)
             ORDER BY l.sha",
        )
        .fetch_all(&mut *conn)
        .await?;
        sqlx::query("DROP TABLE temp.gc_listed")
            .execute(&mut *conn)
            .await?;
        Ok(rows.iter().map(|r| r.get::<String, _>("sha")).collect())
    }
}
