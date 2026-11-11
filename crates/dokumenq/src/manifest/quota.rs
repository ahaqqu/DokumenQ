//! The §2.3 A7 upload-quota lease lifecycle and per-app upload cap: reserve
//! at mint ([`Store::reserve_quota`]), settle at commit
//! ([`Store::record_upload`] — the quota re-check, the `documents` +
//! `object_refs` rows and the §5.5 audit row in one `BEGIN IMMEDIATE`
//! transaction), release on failure and the §3.2 GC reap close the
//! lifecycle. Split out of `manifest.rs` (issue #29, the byte_endpoints
//! file-split precedent): pure code movement, every item still reachable at
//! `crate::manifest::*` via the parent's re-exports.

use sqlx::Row;

use super::audit::AuditEntry;
use super::documents::SubjectKind;
use super::{Store, StoreError};
use crate::util;

/// A completed upload to record (§3.2 `documents` + `object_refs`).
/// `owner_subject` carries the opaque subject the path had in hand — its
/// SHAPE is not encoded in the name: `owner_subject_kind` fixes whether it
/// is the signed-URL subject_tag (byte path, [`SubjectKind::SubjectTag`])
/// or the raw app-owned subject (app-token upload, [`SubjectKind::Raw`])
/// at write time (R3-A1 adjudication), mirroring the `documents` columns
/// it binds.
#[derive(Debug, Clone)]
pub struct NewDocument<'a> {
    pub id: &'a str,
    pub app_id: &'a str,
    pub collection: Option<&'a str>,
    pub owner_subject: &'a str,
    pub owner_subject_kind: SubjectKind,
    pub filename: &'a str,
    pub mime: &'a str,
    pub size: i64,
    pub sha256: &'a str,
    pub home_node: &'a str,
    pub created_at: i64,
}

/// Per-app upload cap lookup result (§2.3). `Missing` means no credential
/// row exists at all — corrupt state on the byte path, callers fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppUploadCap {
    /// Credential row exists; `None` = no override, use the config default.
    Row(Option<i64>),
    Missing,
}

/// Outcome of [`Store::reserve_quota`] (§2.3 A7 semantics): the
/// reserve-at-mint half of the quota lease. `BytesExceeded`/`ObjectsExceeded`
/// are matched onto the typed 413 by the callers; `AppUnknown` is corrupt
/// state and fails closed (503).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    /// Reservation written — the upload may proceed; the commit settles it.
    Reserved,
    /// The app carries no aggregate quota — nothing to reserve, and the
    /// commit-time re-check is a no-op for this app.
    Unlimited,
    /// The requesting app already holds a document row for this doc_id
    /// (issue #23, OQ-3(i) own-key exclusion at reserve time): the byte path
    /// is create-only, so no new bytes can ever land — the replay guard
    /// answers the reconcile 409 (§3.3 step 5) and no lease is taken. A
    /// retried upload must not pay its own size twice.
    DocumentExists,
    /// The declared bytes would push the app past `quota_bytes`.
    BytesExceeded { limit: i64 },
    /// One more object would push the app past `quota_objects`.
    ObjectsExceeded { limit: i64 },
    /// No credential row exists — corrupt state; callers fail closed (503).
    AppUnknown,
}

/// How long a quota reservation stays live without a settle (§3.2
/// `quota_reservations.expires_at`). Generous enough for a slow mobile
/// upload of a capped object; expired rows are released by GC — reaped
/// opportunistically by [`Store::reserve_quota`] and
/// [`Store::reap_expired_reservations`] (the admin sweep) so an abandoned
/// upload cannot hold its lease forever.
pub const RESERVATION_TTL_SECS: i64 = 3600;

impl Store {
    /// §2.3 A7 quota reservation — the reserve half of reserve-at-mint /
    /// settle-at-commit. Called at `/v1/authorize` (signed PUT intent,
    /// `bytes` = the signed descriptor size) and at `PUT /v1/documents`
    /// (app-token upload, `bytes` = the per-object cap — the multipart form
    /// declares no size, so the cap is the honest upper bound the commit
    /// settles down from). Runs in a `BEGIN IMMEDIATE` transaction with the
    /// usage reads, so concurrent authorizes cannot both pass the same
    /// headroom.
    ///
    /// Expired reservations are reaped first (§3.2: GC releases the lease)
    /// — the table only ever holds in-flight uploads, so the delete is
    /// bounded by live traffic, not history.
    ///
    /// The reservation row is written only when at least one aggregate quota
    /// is configured (`Unlimited` apps write no rows); the commit-time
    /// re-check in [`Store::record_upload`] stays the authoritative
    /// enforcement either way.
    ///
    /// Two OQ-3(i) own-key rules (issue #23) extend the §2.3 A7 pattern to
    /// client-chosen doc_ids:
    ///
    /// - **Own-document exclusion at reserve time** — when the requesting
    ///   app already holds a `documents` row for this doc_id (live or
    ///   soft-deleted), the outcome is [`ReserveOutcome::DocumentExists`]:
    ///   no lease is taken and no headroom is demanded, because the byte
    ///   path is create-only and the replay guard will answer the reconcile
    ///   409. The exclusion is app-scoped: a FOREIGN app's row stays
    ///   indistinguishable from a fresh key here, so a quota-exhausted app
    ///   cannot distinguish "fresh" from "taken elsewhere" at authorize
    ///   time (§2.3 — the existence signal stays at the byte path's 409).
    /// - **Own-lease renewal** — the insert is an upsert on `doc_id` (the
    ///   PK), so re-authorizing an intent whose earlier attempt left a live
    ///   lease RENEWS that lease (the headroom check above excludes the
    ///   doc's own reservation, `reserved_*_conn`) instead of double-
    ///   reserving or hitting the PK as a 500. The lease is advisory until
    ///   the commit-time re-check; a pathological cross-app same-id race
    ///   simply re-points the single lease row, and the authoritative
    ///   enforcement never depended on it.
    pub async fn reserve_quota(
        &self,
        app_id: &str,
        doc_id: &str,
        bytes: i64,
        now: i64,
    ) -> Result<ReserveOutcome, StoreError> {
        let mut conn = self.immediate_tx_conn().await?;
        let result = Self::reserve_quota_tx(&mut conn, app_id, doc_id, bytes, now).await;
        Self::finish_immediate_tx(conn, result).await
    }

    /// [`Store::reserve_quota`]'s transaction body (plain lifetime — the
    /// connection is borrowed for the duration).
    async fn reserve_quota_tx(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
        doc_id: &str,
        bytes: i64,
        now: i64,
    ) -> Result<ReserveOutcome, StoreError> {
        Self::reap_expired_reservations_conn(conn, now).await?;
        let Some((quota_bytes, quota_objects)) = Self::app_quotas_conn(conn, app_id).await? else {
            return Ok(ReserveOutcome::AppUnknown);
        };
        if quota_bytes.is_none() && quota_objects.is_none() {
            return Ok(ReserveOutcome::Unlimited);
        }
        // OQ-3(i) own-document exclusion (issue #23): the app's own row for
        // this key — live or soft-deleted (the replay guard covers both,
        // doc_ids are taken forever) — means no bytes can land; skip the
        // reserve entirely instead of demanding the size a second time.
        if Self::app_document_exists_conn(conn, app_id, doc_id).await? {
            return Ok(ReserveOutcome::DocumentExists);
        }
        if let Some(limit) = quota_bytes {
            let live = Self::live_bytes_conn(conn, app_id).await?;
            let reserved = Self::reserved_bytes_conn(conn, app_id, doc_id, now).await?;
            if live.saturating_add(reserved).saturating_add(bytes) > limit {
                return Ok(ReserveOutcome::BytesExceeded { limit });
            }
        }
        if let Some(limit) = quota_objects {
            let live = Self::live_objects_conn(conn, app_id).await?;
            let reserved = Self::reserved_objects_conn(conn, app_id, doc_id, now).await?;
            if live.saturating_add(reserved).saturating_add(1) > limit {
                return Ok(ReserveOutcome::ObjectsExceeded { limit });
            }
        }
        // The upsert is the own-lease renewal (issue #23): the doc's own
        // reservation row is replaced, never duplicated and never a PK
        // violation on a re-authorized doc_id.
        sqlx::query(
            "INSERT INTO quota_reservations (doc_id, app_id, bytes, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(doc_id) DO UPDATE SET
                app_id = excluded.app_id,
                bytes = excluded.bytes,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at",
        )
        .bind(doc_id)
        .bind(app_id)
        .bind(bytes)
        .bind(now)
        .bind(now + RESERVATION_TTL_SECS)
        .execute(&mut *conn)
        .await?;
        Ok(ReserveOutcome::Reserved)
    }

    /// Whether the app itself already holds a `documents` row for this
    /// doc_id — live OR soft-deleted (the replay guard reserves the id
    /// forever, R2-A1). Scoped by `app_id` so a foreign app's row is
    /// indistinguishable from a fresh key (§2.3 no-existence-leak rule);
    /// the OQ-3(i) reserve-skip's predicate (issue #23).
    async fn app_document_exists_conn(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
        doc_id: &str,
    ) -> Result<bool, StoreError> {
        Ok(
            sqlx::query("SELECT 1 FROM documents WHERE id = ?1 AND app_id = ?2")
                .bind(doc_id)
                .bind(app_id)
                .fetch_optional(&mut *conn)
                .await?
                .is_some(),
        )
    }

    /// Releases one reservation (§2.3 settle's sibling): called when an
    /// upload that reserved quota fails AFTER the reserve — the lease must
    /// not hold for [`RESERVATION_TTL_SECS`] on a request that already
    /// answered. Best-effort by contract at the callers; the store reports
    /// the outcome anyway. A missing row is fine (never reserved, or the
    /// commit already settled it).
    pub async fn release_reservation(&self, doc_id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM quota_reservations WHERE doc_id = ?1")
            .bind(doc_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Reaps every expired reservation (§3.2 GC release) — the admin GC
    /// sweep's lease pass. Returns the number of rows released; each sweep
    /// that reaps any reports it in its audit rows (§5.5).
    pub async fn reap_expired_reservations(&self, now: i64) -> Result<u64, StoreError> {
        let result = sqlx::query("DELETE FROM quota_reservations WHERE expires_at <= ?1")
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    /// The connection-scoped reap used inside the immediate transactions
    /// (reserve and commit re-checks) — same predicate as
    /// [`Store::reap_expired_reservations`], run on the transaction's own
    /// connection so the counts that follow it see the reaped state.
    async fn reap_expired_reservations_conn(
        conn: &mut sqlx::SqliteConnection,
        now: i64,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM quota_reservations WHERE expires_at <= ?1")
            .bind(now)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// `(quota_bytes, quota_objects)` for one app — `None` row means the
    /// credential does not exist (corrupt state on an upload path).
    async fn app_quotas_conn(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
    ) -> Result<Option<(Option<i64>, Option<i64>)>, StoreError> {
        let row =
            sqlx::query("SELECT quota_bytes, quota_objects FROM app_credentials WHERE app_id = ?1")
                .bind(app_id)
                .fetch_optional(&mut *conn)
                .await?;
        Ok(row.map(|r| (r.get("quota_bytes"), r.get("quota_objects"))))
    }

    /// §2.3: quota counts LOGICAL bytes — `SUM(documents.size)` over live
    /// rows (soft-deleted rows stop counting; deduped disk never enters).
    async fn live_bytes_conn(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
    ) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(size), 0) AS n FROM documents
             WHERE app_id = ?1 AND deleted_at IS NULL",
        )
        .bind(app_id)
        .fetch_one(&mut *conn)
        .await?;
        Ok(row.get("n"))
    }

    /// Bytes currently held by the app's unexpired reservations, excluding
    /// `exclude_doc` (the commit re-check excludes the lease it is about to
    /// settle; the reserve excludes the id it is about to insert).
    async fn reserved_bytes_conn(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
        exclude_doc: &str,
        now: i64,
    ) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(bytes), 0) AS n FROM quota_reservations
             WHERE app_id = ?1 AND doc_id <> ?2 AND expires_at > ?3",
        )
        .bind(app_id)
        .bind(exclude_doc)
        .bind(now)
        .fetch_one(&mut *conn)
        .await?;
        Ok(row.get("n"))
    }

    /// Live object count for the app (§2.3 `quota_objects`).
    async fn live_objects_conn(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
    ) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM documents
             WHERE app_id = ?1 AND deleted_at IS NULL",
        )
        .bind(app_id)
        .fetch_one(&mut *conn)
        .await?;
        Ok(row.get("n"))
    }

    /// Unexpired reservation count for the app (one row = one in-flight
    /// object), excluding `exclude_doc` (see [`Store::reserved_bytes_conn`]).
    async fn reserved_objects_conn(
        conn: &mut sqlx::SqliteConnection,
        app_id: &str,
        exclude_doc: &str,
        now: i64,
    ) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM quota_reservations
             WHERE app_id = ?1 AND doc_id <> ?2 AND expires_at > ?3",
        )
        .bind(app_id)
        .bind(exclude_doc)
        .bind(now)
        .fetch_one(&mut *conn)
        .await?;
        Ok(row.get("n"))
    }

    /// Per-app upload cap (§2.3: per-app `max_upload_bytes` override wins
    /// over the config default, enforced at authorize and again at PUT
    /// completion). Not restricted to active credentials on purpose: an
    /// in-flight signed PUT minted before revocation must still complete
    /// within its TTL; revocation stops future authorizes (§2.3).
    pub async fn find_app_upload_cap(&self, app_id: &str) -> Result<AppUploadCap, StoreError> {
        let row = sqlx::query("SELECT max_upload_bytes FROM app_credentials WHERE app_id = ?1")
            .bind(app_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(match row {
            Some(r) => AppUploadCap::Row(r.try_get::<Option<i64>, _>(0)?),
            None => AppUploadCap::Missing,
        })
    }

    /// Records a completed upload atomically (§3.2, §6 signed-PUT: "manifest
    /// row created; audited"): the quota re-check + settle, the `documents`
    /// row, its `object_refs` row (refcount by sha256 — §3.2) and the §5.5
    /// audit row commit in one `BEGIN IMMEDIATE` transaction, so an upload
    /// can never be manifested without its audit row (§5.5 fail-closed,
    /// mirroring the mint rule from PR #6 A2).
    ///
    /// Quota is enforced AGAIN at PUT completion (§2.3), inside the same
    /// write transaction as the commit: live bytes/objects plus the OTHER
    /// in-flight reservations (each concurrent upload holds its own lease)
    /// plus this document must stay within `quota_bytes`/`quota_objects` —
    /// over the limit rejects with [`StoreError::QuotaExceeded`], leaving at
    /// most an orphan object for GC (§3.3), never a row past its quota. The
    /// reservation for `doc.id` is then SETTLED (deleted) in the same
    /// transaction — reserve-at-mint, settle-at-commit (A7).
    ///
    /// The subject shape is fixed at write time (`subject_kind`, R3-A1
    /// adjudication): the byte path records [`SubjectKind::SubjectTag`], the
    /// app-token upload records [`SubjectKind::Raw`] — read-time matching
    /// (list filter, audit-tag derivation) is then exact, never a shape
    /// guess.
    ///
    /// The `documents.id` primary key is the authoritative replay guard
    /// (R2-A1): two concurrent uploads of the same doc_id can both pass the
    /// advisory pre-check ([`Store::find_document_any_state`], the
    /// issue-#23 payload-aware form of the retired boolean guard), so the
    /// PK violation of the loser is mapped to [`StoreError::DuplicateDocument`]
    /// — the caller turns it into the typed conflict (409) with its own
    /// audit row, never a 500. Any other unique violation is impossible
    /// here: the `documents` insert runs first and the remaining tables
    /// carry no unique constraint the two inserts could collide on.
    pub async fn record_upload(
        &self,
        doc: NewDocument<'_>,
        audit: AuditEntry<'_>,
    ) -> Result<(), StoreError> {
        let now = util::unix_now();
        let mut conn = self.immediate_tx_conn().await?;
        let result = Self::record_upload_tx(&mut conn, doc, audit, now).await;
        Self::finish_immediate_tx(conn, result).await
    }

    /// [`Store::record_upload`]'s transaction body (plain lifetime — the
    /// connection is borrowed for the duration).
    async fn record_upload_tx(
        conn: &mut sqlx::SqliteConnection,
        doc: NewDocument<'_>,
        audit: AuditEntry<'_>,
        now: i64,
    ) -> Result<(), StoreError> {
        // Lease bookkeeping first: expired reservations of every app are
        // reaped so the counts below reflect live demand only (§3.2 GC
        // release; bounded by in-flight uploads).
        Self::reap_expired_reservations_conn(conn, now).await?;
        // Quota re-check (§2.3 "again at PUT completion"). A missing
        // credential row means no quota is knowable for this app — the
        // store layer does not invent one; the HTTP surfaces are the
        // fail-closed gate for vanished rows (both upload pre-checks answer
        // 503 via resolve_upload_cap before any byte streams). The service
        // never deletes credential rows (revocation keeps them), so
        // production commits always find one.
        let (quota_bytes, quota_objects) = Self::app_quotas_conn(conn, doc.app_id)
            .await?
            .unwrap_or((None, None));
        if let Some(limit) = quota_bytes {
            let live = Self::live_bytes_conn(conn, doc.app_id).await?;
            // The doc's OWN lease is excluded: it is the lease this commit is
            // about to settle (a lease sized for the declared bytes; the
            // multipart path reserves the cap and settles down). Counting it
            // would double-charge the upload against its own reservation.
            let reserved = Self::reserved_bytes_conn(conn, doc.app_id, doc.id, now).await?;
            if live.saturating_add(reserved).saturating_add(doc.size) > limit {
                return Err(StoreError::QuotaExceeded);
            }
        }
        if let Some(limit) = quota_objects {
            let live = Self::live_objects_conn(conn, doc.app_id).await?;
            let reserved = Self::reserved_objects_conn(conn, doc.app_id, doc.id, now).await?;
            if live.saturating_add(reserved).saturating_add(1) > limit {
                return Err(StoreError::QuotaExceeded);
            }
        }

        let result = sqlx::query(
            "INSERT INTO documents (id, app_id, collection, owner_subject, subject_kind,
                                   filename, mime, size, sha256, home_node, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(doc.id)
        .bind(doc.app_id)
        .bind(doc.collection)
        .bind(doc.owner_subject)
        .bind(doc.owner_subject_kind.as_str())
        .bind(doc.filename)
        .bind(doc.mime)
        .bind(doc.size)
        .bind(doc.sha256)
        .bind(doc.home_node)
        .bind(doc.created_at)
        .execute(&mut *conn)
        .await;
        if let Err(e) = &result
            && e.as_database_error()
                .is_some_and(|db| db.is_unique_violation())
        {
            // Typed replay outcome (R2-A1): the tx rolls back on return, the
            // caller reports the conflict and writes the loser's audit row.
            // The reservation survives the rollback (settle happens below
            // it) — the caller releases it.
            return Err(StoreError::DuplicateDocument);
        }
        result.map_err(StoreError::from)?;
        sqlx::query("INSERT INTO object_refs (app_id, document_id, sha256) VALUES (?1, ?2, ?3)")
            .bind(doc.app_id)
            .bind(doc.id)
            .bind(doc.sha256)
            .execute(&mut *conn)
            .await?;
        // §2.3 A7 settle: the reservation is consumed by the commit — the
        // same transaction that manifests the document frees the lease, so
        // an interrupted commit never loses or leaks it.
        sqlx::query("DELETE FROM quota_reservations WHERE doc_id = ?1")
            .bind(doc.id)
            .execute(&mut *conn)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip,
                                    result, detail, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(now)
        .bind(audit.app_id)
        .bind(audit.subject_tag)
        .bind(audit.action)
        .bind(audit.document_id)
        .bind(audit.node)
        .bind(audit.ip)
        .bind(audit.result)
        .bind(audit.detail)
        .bind(audit.request_id)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }
}
