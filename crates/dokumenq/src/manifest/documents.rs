//! Document records (DESIGN.md §3.2 `documents`, §6): app-scoped lookups
//! (live, any-state, soft-deleted), keyset-paginated listing, soft delete and
//! restore — the tombstone half of the §9 Q6 grace-window lifecycle. Soft
//! delete and restore write their §5.5 audit row in the SAME transaction
//! (fail-closed). Split out of `manifest.rs` (issue #29, the byte_endpoints
//! file-split precedent): pure code movement, every item still reachable at
//! `crate::manifest::*` via the parent's re-exports.

use sqlx::FromRow;

use super::audit::AuditEntry;
use super::{Store, StoreError};
use crate::util;

/// A live document as needed by the byte path (§6 signed GET/PUT): the
/// stored mime, size, digest and sanitized filename. App-scoping is enforced
/// by the lookup, not by this struct.
#[derive(Debug, Clone, FromRow)]
pub struct DocumentMeta {
    pub id: String,
    pub mime: String,
    pub size: i64,
    pub sha256: String,
    pub filename: String,
}

/// A live document with its full §3.2 metadata, as needed by the
/// documents-CRUD endpoints (§6). `owner_subject` is the opaque subject the
/// calling app owns (§1/§3.2) — the tag for byte-path rows (§2.4 keeps raw
/// subjects out of signed URLs), the raw subject for app-token upload rows;
/// `subject_kind` (R3-A1 write-time adjudication) says which shape is
/// stored, so callers never guess. Callers must never copy a raw
/// `owner_subject` into URLs or audit rows (§5.5 rows carry the
/// subject_tag only).
#[derive(Debug, Clone, FromRow)]
pub struct DocumentRecord {
    pub id: String,
    pub app_id: String,
    pub collection: Option<String>,
    pub owner_subject: String,
    /// Which shape `owner_subject` carries (§3.2): `'subject_tag'` for
    /// byte-path rows, `'raw'` for app-token upload rows (migration 0002).
    pub subject_kind: String,
    pub filename: String,
    pub mime: String,
    pub size: i64,
    pub sha256: String,
    pub home_node: String,
    pub created_at: i64,
}

/// The two shapes `documents.owner_subject` can carry (§3.2, §2.4), fixed
/// at WRITE time (the R3-A1 adjudication of issue #5): a raw subject can
/// deliberately mimic the tag's hex shape, so disambiguation is a stored
/// column (`documents.subject_kind`, migration 0002), never a read-time
/// shape guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    /// The §2.4 truncated-HMAC tag (byte path). May be copied into audit
    /// rows verbatim (§5.5 A1 pattern).
    SubjectTag,
    /// The app's raw opaque subject (app-token upload). Never copied into
    /// URLs or audit rows — always HMAC-derived first.
    Raw,
}

impl SubjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SubjectTag => "subject_tag",
            Self::Raw => "raw",
        }
    }
}

/// Filters for [`Store::list_documents`] (§6: `collection`, `subject`,
/// `since`, plus the keyset cursor). The `subject` filter is kind-exact
/// (R3-A1 write-time adjudication): `subject_raw` matches rows stored with
/// `subject_kind = 'raw'`, `subject_tag` matches rows stored with
/// `subject_kind = 'subject_tag'` — the caller (who owns the signer)
/// supplies the app's subject as `subject_raw` and its derived tag as
/// `subject_tag`, so a raw subject that mimics the tag shape can never
/// alias the other shape's rows.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListFilter<'a> {
    pub collection: Option<&'a str>,
    pub subject_raw: Option<&'a str>,
    pub subject_tag: Option<&'a str>,
    /// Inclusive lower bound on `created_at` (unix epoch seconds, §6 `since`).
    pub since: Option<i64>,
    /// Exclusive keyset position `(created_at, id)` — the next page starts
    /// strictly after this row.
    pub after: Option<(i64, &'a str)>,
}

/// Outcome of [`Store::soft_delete_document`] (§6): `Deleted` carries the
/// timestamp that was set; `NotFound` covers unknown, foreign-app, and
/// already-deleted documents — the caller maps all three to the same
/// uniform 404, never a distinct "was deleted" body (§2.3, no existence
/// oracle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftDeleteOutcome {
    Deleted { deleted_at: i64 },
    NotFound,
}

/// Outcome of [`Store::restore_document`] (§6 restore): `Restored` carries
/// the timestamp of the undo; `NotFound` covers unknown, foreign-app,
/// already-live (nothing to restore), and GC-collected documents — the
/// caller maps all four to the same uniform 404 (§2.3 no existence oracle:
/// a live row must not be distinguishable from a missing one through the
/// restore surface either).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    Restored { restored_at: i64 },
    NotFound,
}

impl Store {
    /// App-scoped existence check for authorize-on-existing-document.
    /// Scoped by `app_id` so a foreign app's object is indistinguishable
    /// from a missing one (§2.3 no-existence-leak rule).
    pub async fn document_exists(&self, app_id: &str, doc_id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query(
            "SELECT 1 FROM documents WHERE id = ?1 AND app_id = ?2 AND deleted_at IS NULL",
        )
        .bind(doc_id)
        .bind(app_id)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }

    /// App-scoped lookup of a live document for the signed-GET byte path
    /// (§6). Scoped by `app_id` (§5.2: signature app must match the
    /// document's app) and excluding soft-deleted rows, so a foreign app's
    /// or deleted document is indistinguishable from a missing one (§2.3) —
    /// the caller maps all of those to the same response.
    pub async fn find_live_document(
        &self,
        app_id: &str,
        doc_id: &str,
    ) -> Result<Option<DocumentMeta>, StoreError> {
        Ok(sqlx::query_as::<_, DocumentMeta>(
            "SELECT id, mime, size, sha256, filename FROM documents
             WHERE id = ?1 AND app_id = ?2 AND deleted_at IS NULL",
        )
        .bind(doc_id)
        .bind(app_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// The row behind a replay-guard hit (issue #23, OQ-3(i)): the full
    /// §3.2 record for a doc_id, ANY app, ANY state — live or soft-deleted
    /// (doc_id is the global primary key, so the predicate mirrors the PK
    /// exactly: soft-deleted rows keep the id reserved, R2-A1; this method
    /// is the one replay-guard lookup since M1.x, retiring the boolean
    /// `document_id_taken` twin, M1X-B1). The CALLER decides what may be
    /// disclosed: the signed-PUT 409 carries the row's digest payload only
    /// when `app_id` equals the signing app, so a foreign replay answers
    /// the same bare conflict as before (§2.3 — the payload never crosses
    /// apps; the create-only status distinction is the spec's accepted
    /// minimum signal, OFFLINE-SYNC.md §0 (c)). The check is advisory —
    /// the authoritative enforcement is the PK, mapped by
    /// [`Store::record_upload`] to [`StoreError::DuplicateDocument`] for
    /// the concurrent interleaving this pre-check cannot close.
    pub async fn find_document_any_state(
        &self,
        doc_id: &str,
    ) -> Result<Option<DocumentRecord>, StoreError> {
        Ok(sqlx::query_as::<_, DocumentRecord>(
            "SELECT id, app_id, collection, owner_subject, subject_kind, filename, mime, size,
                    sha256, home_node, created_at
             FROM documents
             WHERE id = ?1",
        )
        .bind(doc_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// App-scoped lookup of a live document with full §3.2 metadata for the
    /// documents-CRUD endpoints (§6). Scoped by `app_id` and excluding
    /// soft-deleted rows for the same reason as [`Store::find_live_document`]
    /// (§2.3): a foreign app's or deleted document is indistinguishable from
    /// a missing one.
    pub async fn find_live_document_record(
        &self,
        app_id: &str,
        doc_id: &str,
    ) -> Result<Option<DocumentRecord>, StoreError> {
        Ok(sqlx::query_as::<_, DocumentRecord>(
            "SELECT id, app_id, collection, owner_subject, subject_kind, filename, mime, size,
                    sha256, home_node, created_at
             FROM documents
             WHERE id = ?1 AND app_id = ?2 AND deleted_at IS NULL",
        )
        .bind(doc_id)
        .bind(app_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Lists the app's live documents for `GET /v1/documents` (§6): oldest
    /// first, ordered by `(created_at, id)`, keyset-paginated — at most
    /// `limit` rows strictly after the `filter.after` position. App-scoped
    /// and soft-delete-hiding (§2.3, §6): a deleted or foreign document is
    /// never returned. `limit` is caller-bounded; this method passes it
    /// through untouched.
    pub async fn list_documents(
        &self,
        app_id: &str,
        filter: ListFilter<'_>,
        limit: i64,
    ) -> Result<Vec<DocumentRecord>, StoreError> {
        let mut qb = sqlx::QueryBuilder::new(
            "SELECT id, app_id, collection, owner_subject, subject_kind, filename, mime, size,
                    sha256, home_node, created_at
             FROM documents WHERE app_id = ",
        );
        qb.push_bind(app_id).push(" AND deleted_at IS NULL");
        if let Some(collection) = filter.collection {
            qb.push(" AND collection = ").push_bind(collection);
        }
        // Kind-exact subject matching (R3-A1 write-time adjudication): each
        // supplied subject shape only matches rows stored in THAT shape —
        // `subject_raw` against `subject_kind = 'raw'` rows, `subject_tag`
        // against `subject_kind = 'subject_tag'` rows. A raw subject that
        // mimics the tag's hex shape therefore cannot alias tag rows (and
        // vice versa), which the previous `owner_subject IN (…)` match could
        // not guarantee.
        let mut subject_shapes: Vec<(&str, &str)> = Vec::with_capacity(2);
        if let Some(raw) = filter.subject_raw {
            subject_shapes.push(("raw", raw));
        }
        if let Some(tag) = filter.subject_tag {
            subject_shapes.push(("subject_tag", tag));
        }
        if !subject_shapes.is_empty() {
            qb.push(" AND (");
            for (i, (kind, value)) in subject_shapes.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                qb.push("(subject_kind = ")
                    .push_bind(*kind)
                    .push(" AND owner_subject = ")
                    .push_bind(*value)
                    .push(")");
            }
            qb.push(")");
        }
        if let Some(since) = filter.since {
            qb.push(" AND created_at >= ").push_bind(since);
        }
        if let Some((after_created_at, after_id)) = filter.after {
            qb.push(" AND (created_at > ")
                .push_bind(after_created_at)
                .push(" OR (created_at = ")
                .push_bind(after_created_at)
                .push(" AND id > ")
                .push_bind(after_id)
                .push("))");
        }
        qb.push(" ORDER BY created_at ASC, id ASC LIMIT ")
            .push_bind(limit);
        Ok(qb
            .build_query_as::<DocumentRecord>()
            .fetch_all(&self.pool)
            .await?)
    }

    /// Soft-deletes a document (§6): sets `deleted_at` and writes the §5.5
    /// audit row in the SAME transaction — §6 pins "audit row written in the
    /// same transaction; audit outlives the document", so a failed audit
    /// INSERT rolls the delete back (fail-closed) and a delete can never
    /// happen unaudited.
    ///
    /// Refcount accounting (§3.2): the `object_refs` row SURVIVES the soft
    /// delete. Refcounted GC counts refs to decide when bytes may be purged;
    /// during the §9 Q6 grace window the document (live *or* soft-deleted)
    /// still references its object, so only the later hard-delete drops the
    /// ref — bytes remain reachable for undo and for sibling documents that
    /// dedupe to the same sha256.
    ///
    /// `NotFound` covers unknown, foreign-app, and already-deleted documents;
    /// nothing mutates and no audit row is written for an operation that did
    /// not happen (the caller writes its own best-effort reject row and
    /// answers the uniform 404, §2.3).
    pub async fn soft_delete_document(
        &self,
        app_id: &str,
        doc_id: &str,
        deleted_at: i64,
        audit: AuditEntry<'_>,
    ) -> Result<SoftDeleteOutcome, StoreError> {
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE documents SET deleted_at = ?1
             WHERE id = ?2 AND app_id = ?3 AND deleted_at IS NULL",
        )
        .bind(deleted_at)
        .bind(doc_id)
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            // Tx drops → rollback; nothing was mutated.
            return Ok(SoftDeleteOutcome::NotFound);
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
        Ok(SoftDeleteOutcome::Deleted { deleted_at })
    }

    /// App-scoped lookup of a SOFT-DELETED document with full §3.2 metadata —
    /// the restore surface's row source (§6 restore: the subject_tag for the
    /// audit row must come from the row being un-deleted, kind-exact per the
    /// A1 rule). Scoped by `app_id` like every documents lookup; a foreign
    /// app's tombstone is indistinguishable from a missing one (§2.3).
    pub async fn find_soft_deleted_document_record(
        &self,
        app_id: &str,
        doc_id: &str,
    ) -> Result<Option<DocumentRecord>, StoreError> {
        Ok(sqlx::query_as::<_, DocumentRecord>(
            "SELECT id, app_id, collection, owner_subject, subject_kind, filename, mime, size,
                    sha256, home_node, created_at
             FROM documents
             WHERE id = ?1 AND app_id = ?2 AND deleted_at IS NOT NULL",
        )
        .bind(doc_id)
        .bind(app_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Restores a soft-deleted document (§6 restore): clears `deleted_at` and
    /// writes the §5.5 audit row in the SAME transaction — the fail-closed
    /// rule §6 pins for DELETE applies to its undo ("document delete/restore,
    /// per §5.5/§6 fail-closed"): a failed audit INSERT rolls the restore
    /// back, so a restore can never happen unaudited.
    ///
    /// GC-race semantics (§3.2 refcounted GC, §9 Q6 window — pinned here and
    /// tested in `tests/document_restore.rs`): the UPDATE is a single
    /// predicate-guarded statement — `deleted_at IS NOT NULL` is the
    /// live-row immunity (a live or never-deleted document cannot be
    /// "restored") and app-scoping keeps it within the tenant. SQLite
    /// serializes writers, so exactly one of the two orderings happens:
    ///
    /// - the restore commits while the row still exists (the sweep has
    ///   listed the candidate but not yet collected it): the restore WINS —
    ///   the sweep's [`Store::collect_document`] then re-checks the dual
    ///   immunity predicate (`deleted_at IS NOT NULL AND deleted_at <=
    ///   cutoff`) inside its own transaction, finds a live row, and becomes
    ///   a no-op. The bytes are safe: the sweep's purge phase re-derives its
    ///   protected set from a FRESH manifest anti-join, which the restored
    ///   `documents` row now guards.
    /// - the sweep collects first (row gone): the restore matches 0 rows and
    ///   answers [`RestoreOutcome::NotFound`] — the uniform 404; the bytes
    ///   are already committed to reclamation.
    ///
    /// The cleared `deleted_at` also re-arms the grace window: the row left
    /// every expired-tombstone query (the anchor is `deleted_at`), and a
    /// RE-delete starts a fresh window from the new timestamp — a restored
    /// document is never immediately GC-eligible (§9 Q6 undo window).
    ///
    /// `NotFound` covers unknown, foreign-app, live (nothing to restore), and
    /// GC-collected documents alike; nothing mutates and no audit row is
    /// written for an operation that did not happen (the caller writes its
    /// own best-effort reject row and answers the uniform 404, §2.3).
    pub async fn restore_document(
        &self,
        app_id: &str,
        doc_id: &str,
        restored_at: i64,
        audit: AuditEntry<'_>,
    ) -> Result<RestoreOutcome, StoreError> {
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE documents SET deleted_at = NULL
             WHERE id = ?1 AND app_id = ?2 AND deleted_at IS NOT NULL",
        )
        .bind(doc_id)
        .bind(app_id)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            // Tx drops → rollback; nothing was mutated.
            return Ok(RestoreOutcome::NotFound);
        }
        sqlx::query(
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip, result,
                                    detail, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(restored_at)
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
        Ok(RestoreOutcome::Restored { restored_at })
    }
}
