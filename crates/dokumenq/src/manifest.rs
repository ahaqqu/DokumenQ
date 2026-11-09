//! SQLite manifest store (DESIGN.md §3.2) — WAL mode, schema evolved via
//! ordered, checked-in migrations. All manifest access goes through this
//! module: it is the internal store interface that keeps the door open for a
//! future Postgres reimplementation (§3.2 upgrade path note).
//!
//! The audit log is append-only (AGENTS.md): this module exposes an INSERT
//! path and nothing else for `audit_log`.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{FromRow, Pool, Row, Sqlite};
use thiserror::Error;

use crate::util;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("manifest open failed: {0}")]
    Open(String),
    #[error("manifest migration failed: {0}")]
    Migrate(String),
    /// A `documents.id` primary-key collision inside [`Store::record_upload`]
    /// (R2-A1): the replay guard checked before the transaction cannot close
    /// the interleaving where two concurrent uploads of the same doc_id both
    /// pass it. Mapped to a typed conflict by the caller — never a 500.
    #[error("document id already taken")]
    DuplicateDocument,
    /// The §2.3 quota re-check at PUT completion failed inside the commit
    /// transaction: the upload would push the app past `quota_bytes` or
    /// `quota_objects`. Mapped to a typed 413 by the caller — the bytes stay
    /// an orphan object until GC reclaims them (§3.3).
    #[error("app quota exceeded")]
    QuotaExceeded,
    /// The credential row vanished between reserve and commit — corrupt
    /// state (revocation keeps the row, only a bug can remove it). Callers
    /// fail closed with the typed 503 their pre-checks use.
    #[error("credential row missing")]
    AppUnknown,
    #[error("manifest query failed: {0}")]
    Query(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        Self::Query(e.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    pool: Pool<Sqlite>,
}

/// An app credential as seen by request handling (§2.3). The secret hash
/// never leaves this module; lookups go by hash. `allowed_origins` is the
/// §2.6 CORS allowlist as stored JSON (`[]` = server-side apps only);
/// `data_class` drives the §5.4 at-rest gate.
#[derive(Debug, Clone, FromRow)]
pub struct AppCredential {
    pub app_id: String,
    pub max_upload_bytes: Option<i64>,
    pub allowed_origins: String,
    pub data_class: String,
    pub quota_bytes: Option<i64>,
    pub quota_objects: Option<i64>,
}

/// §2.3 data classes (§5.4): `identity` is the at-rest gate — registration
/// requires the vps-written LUKS attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataClass {
    General,
    Identity,
}

impl DataClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Identity => "identity",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "general" => Some(Self::General),
            "identity" => Some(Self::Identity),
            _ => None,
        }
    }
}

/// A new app credential to register (§2.3, §6): policy arrives at
/// registration; the secret is stored only as its SHA-256 hash.
#[derive(Debug, Clone)]
pub struct NewAppCredential<'a> {
    pub app_id: &'a str,
    pub secret_hash: &'a str,
    /// §2.6 CORS allowlist, stored as a JSON array of origin strings.
    pub allowed_origins_json: &'a str,
    pub data_class: DataClass,
    pub quota_bytes: Option<i64>,
    pub quota_objects: Option<i64>,
    pub max_upload_bytes: Option<i64>,
    /// §3.2/§9.1.9 per-app soft-delete → hard-delete window override, in
    /// days. `None` = the global `DOKUMENQ_GC_GRACE_DAYS`; `Some(0)` is the
    /// vault's hard-delete contract (the global knob forbids 0, the per-app
    /// override exists exactly to allow it).
    pub gc_grace_days: Option<i64>,
    pub created_at: i64,
}

/// A policy PATCH for one registered app (§6 PATCH, §2.3). `None` = leave
/// the column untouched; the tri-state quota/grace fields use `Some(None)`
/// to CLEAR the override (unlimited / the global window) and `Some(Some(v))`
/// to set it — the HTTP layer validates every set value against the same
/// rules registration enforces (§6 PATCH: "validation identical to
/// registration").
#[derive(Debug, Clone, Default)]
pub struct AppPolicyUpdate {
    /// §2.6 CORS allowlist as stored JSON — `Some("[]")` clears it
    /// (server-side only again).
    pub allowed_origins_json: Option<String>,
    /// §5.4 data class (the same at-rest attestation gate as registration).
    pub data_class: Option<DataClass>,
    pub quota_bytes: Option<Option<i64>>,
    pub quota_objects: Option<Option<i64>>,
    pub max_upload_bytes: Option<Option<i64>>,
    /// §3.2/§9.1.9 per-app grace override; `Some(None)` = inherit the
    /// global window again.
    pub gc_grace_days: Option<Option<i64>>,
}

/// An app as the §6 admin list shows it: policy and state, never secret
/// material (hashes stay in the module).
#[derive(Debug, Clone, FromRow)]
pub struct AppAdminView {
    pub app_id: String,
    pub allowed_origins: String,
    pub data_class: String,
    pub quota_bytes: Option<i64>,
    pub quota_objects: Option<i64>,
    pub max_upload_bytes: Option<i64>,
    /// §3.2 per-app GC grace override (`None` = global default, §9.1.9).
    pub gc_grace_days: Option<i64>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

/// One append-only audit row (§5.5). `subject_tag` is the correlation tag
/// from [`crate::signing::Signer::subject_tag`] — never a raw subject.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditEntry<'a> {
    pub node: &'a str,
    pub app_id: Option<&'a str>,
    pub subject_tag: Option<&'a str>,
    pub action: &'a str,
    pub document_id: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub result: &'a str,
    /// Optional per-object identity (migration 0004, R6-A3): the
    /// content-addressed sha a `gc.object.purge` row attempts to destroy —
    /// the most destructive action's rows must answer "which bytes, what
    /// outcome" (§5.5 audit outlives the data). Every other action carries
    /// `None`.
    pub detail: Option<&'a str>,
    /// Request correlation id (migration 0005, §5.5/§6): the ULID the
    /// response carries as `X-Request-Id`, so audit rows join with nginx and
    /// operator tooling. `None` for background rows (the GC sweep).
    pub request_id: Option<&'a str>,
}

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
    /// Opens (creating if needed) the manifest at `path` and applies pending
    /// migrations. WAL mode for single-writer/concurrent-reader (§3.2).
    pub async fn open(path: &Path, max_connections: u32) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections)
            .connect_with(options)
            .await
            .map_err(|e| StoreError::Open(e.to_string()))?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|e| StoreError::Migrate(e.to_string()))?;
        Ok(Self { pool })
    }

    /// Readiness probe (§6): proves the manifest accepts a write transaction
    /// (BEGIN IMMEDIATE takes the write lock, then rolls back — nothing
    /// mutates).
    pub async fn readiness(&self) -> Result<(), StoreError> {
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        sqlx::query("ROLLBACK").execute(&mut *conn).await?;
        Ok(())
    }

    /// Acquires a pooled connection already inside a `BEGIN IMMEDIATE`
    /// transaction — the write lock is taken BEFORE the first read, so a
    /// read-modify-write sequence (the quota checks) can never act on a
    /// stale snapshot: SQLite serializes every such transaction, and a
    /// concurrent commit is either fully applied before our reads or fully
    /// applied after ours (§3.2 single-writer WAL). A deferred
    /// `pool.begin()` would open the reads under a snapshot and fail the
    /// later write with SQLITE_BUSY_SNAPSHOT instead — the wrong shape for
    /// check-then-commit logic. The caller runs its transaction body against
    /// the connection and hands the outcome to [`Store::finish_immediate_tx`].
    async fn immediate_tx_conn(&self) -> Result<sqlx::pool::PoolConnection<Sqlite>, StoreError> {
        let mut conn = self.pool.acquire().await?;
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
        Ok(conn)
    }

    /// Commits an [`Store::immediate_tx_conn`] transaction on `Ok`, rolls it
    /// back on `Err` — the caller's outcome stays atomic with its reads.
    async fn finish_immediate_tx<T>(
        conn: sqlx::pool::PoolConnection<Sqlite>,
        result: Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut conn = conn;
        match result {
            Ok(value) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(value)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                Err(e)
            }
        }
    }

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

    /// Constant-failure lookup of an app by the SHA-256 hex of its presented
    /// bearer secret; revoked credentials never authenticate (§2.3).
    pub async fn find_active_app_by_secret_hash(
        &self,
        secret_hash: &str,
    ) -> Result<Option<AppCredential>, StoreError> {
        Ok(sqlx::query_as::<_, AppCredential>(
            "SELECT app_id, max_upload_bytes, allowed_origins, data_class, quota_bytes,
                    quota_objects
             FROM app_credentials
             WHERE secret_hash = ?1 AND revoked_at IS NULL",
        )
        .bind(secret_hash)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Registers a credential with its §2.3/§2.6/§5.4 policy. Only the
    /// SHA-256 hash of the secret is stored — the plaintext exists solely
    /// in the registration response (§2.3, §6).
    pub async fn insert_app_credential(&self, app: NewAppCredential<'_>) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO app_credentials (app_id, secret_hash, allowed_origins, data_class,
                                        quota_bytes, quota_objects, max_upload_bytes,
                                        gc_grace_days, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(app.app_id)
        .bind(app.secret_hash)
        .bind(app.allowed_origins_json)
        .bind(app.data_class.as_str())
        .bind(app.quota_bytes)
        .bind(app.quota_objects)
        .bind(app.max_upload_bytes)
        .bind(app.gc_grace_days)
        .bind(app.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// §5.4 runtime gate input: the app's stored `data_class` (§2.3).
    /// `None` = unknown app (corrupt state on the byte path — the signed
    /// URL names an app that just verified, so the row must exist).
    pub async fn find_app_data_class(&self, app_id: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT data_class FROM app_credentials WHERE app_id = ?1")
            .bind(app_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get("data_class")))
    }

    /// The §2.6 CORS allowlist for one app (by id). `None` = unknown app;
    /// `Some(vec![])` = server-side app (no browser origins). Parsing the
    /// stored JSON here keeps every consumer on one contract.
    pub async fn find_app_allowed_origins(
        &self,
        app_id: &str,
    ) -> Result<Option<Vec<String>>, StoreError> {
        let row = sqlx::query("SELECT allowed_origins FROM app_credentials WHERE app_id = ?1")
            .bind(app_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            None => Ok(None),
            Some(r) => {
                let raw: String = r.get("allowed_origins");
                let origins = serde_json::from_str(&raw)
                    .map_err(|e| StoreError::Query(format!("corrupt allowed_origins: {e}")))?;
                Ok(Some(origins))
            }
        }
    }

    /// Lists every registered app for the §6 admin view (policy + state,
    /// never secret material).
    pub async fn list_apps(&self) -> Result<Vec<AppAdminView>, StoreError> {
        Ok(sqlx::query_as::<_, AppAdminView>(
            "SELECT app_id, allowed_origins, data_class, quota_bytes, quota_objects,
                    max_upload_bytes, gc_grace_days, created_at, revoked_at
             FROM app_credentials
             ORDER BY created_at ASC, app_id ASC",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Revokes a credential (§2.3, §6): sets `revoked_at`; outstanding
    /// signed URLs die within one TTL, and the app token stops
    /// authenticating immediately. Returns `false` for an unknown app.
    pub async fn revoke_app(&self, app_id: &str, revoked_at: i64) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE app_credentials SET revoked_at = ?1 WHERE app_id = ?2")
            .bind(revoked_at)
            .bind(app_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// One app as the §6 admin view — the single-app form of
    /// [`Store::list_apps`] (policy + state, never secret material). `None`
    /// = unknown app (the caller maps it to the admin-surface typed 404).
    pub async fn find_app_admin_view(
        &self,
        app_id: &str,
    ) -> Result<Option<AppAdminView>, StoreError> {
        Ok(sqlx::query_as::<_, AppAdminView>(
            "SELECT app_id, allowed_origins, data_class, quota_bytes, quota_objects,
                    max_upload_bytes, gc_grace_days, created_at, revoked_at
             FROM app_credentials
             WHERE app_id = ?1",
        )
        .bind(app_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Applies a policy PATCH to one registered app (§6 PATCH, §2.3): only
    /// the provided fields change (`None` = leave untouched), each provided
    /// value having been validated by the caller against the SAME rules
    /// registration enforces — the validation lives at the HTTP surface so
    /// registration and PATCH cannot drift. `Some(None)` in the tri-state
    /// quota/grace fields clears the override (back to unlimited / the
    /// global window); `allowed_origins_json`/`data_class` are `Some` when
    /// they should be SET (a cleared allowlist is the `"[]"` JSON).
    ///
    /// Returns the refreshed [`AppAdminView`], or `None` when the app is
    /// unknown (nothing mutated). Revoked apps stay patchable: the row is
    /// the policy of record and revocation gates authentication, not
    /// administration.
    pub async fn update_app_policy(
        &self,
        app_id: &str,
        update: AppPolicyUpdate,
    ) -> Result<Option<AppAdminView>, StoreError> {
        let mut sets: usize = 0;
        let mut qb = sqlx::QueryBuilder::new("UPDATE app_credentials SET ");
        if let Some(origins_json) = update.allowed_origins_json {
            qb.push("allowed_origins = ").push_bind(origins_json);
            sets += 1;
        }
        if let Some(data_class) = update.data_class {
            if sets > 0 {
                qb.push(", ");
            }
            qb.push("data_class = ").push_bind(data_class.as_str());
            sets += 1;
        }
        for (column, value) in [
            ("quota_bytes", update.quota_bytes),
            ("quota_objects", update.quota_objects),
            ("max_upload_bytes", update.max_upload_bytes),
            ("gc_grace_days", update.gc_grace_days),
        ] {
            if let Some(value) = value {
                if sets > 0 {
                    qb.push(", ");
                }
                qb.push(column).push(" = ").push_bind(value);
                sets += 1;
            }
        }
        if sets == 0 {
            // An empty PATCH is a read of the current policy — still 404 for
            // an unknown app, so the caller must check existence either way.
            return self.find_app_admin_view(app_id).await;
        }
        qb.push(" WHERE app_id = ").push_bind(app_id);
        let result = qb.build().execute(&self.pool).await?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        self.find_app_admin_view(app_id).await
    }

    /// Rotates an app secret (§6 rotate, §2.3 "rotation = issue new
    /// credential, revoke old"): the stored hash is REPLACED, so the old
    /// secret stops authenticating immediately — there is no
    /// `secret_prev_hash` overlap window in the shipped schema (DESIGN.md
    /// §3.2/§5.12 sketch it; the delta is disclosed in API.md §9), mirroring
    /// revoke's immediacy. Returns the refreshed [`AppAdminView`], or `None`
    /// for an unknown app (nothing mutated). A 256-bit random hash
    /// colliding with another app's UNIQUE `secret_hash` is the only
    /// rejection — practically impossible, and a 500 is the honest answer
    /// to a broken RNG.
    pub async fn rotate_app_secret(
        &self,
        app_id: &str,
        secret_hash: &str,
    ) -> Result<Option<AppAdminView>, StoreError> {
        let result = sqlx::query("UPDATE app_credentials SET secret_hash = ?1 WHERE app_id = ?2")
            .bind(secret_hash)
            .bind(app_id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        self.find_app_admin_view(app_id).await
    }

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

    /// Appends an audit row (§5.5). Failures are reported to the caller so
    /// handlers can log them without masking the original outcome.
    pub async fn audit(&self, entry: AuditEntry<'_>) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip, result,
                                    detail, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(util::unix_now())
        .bind(entry.app_id)
        .bind(entry.subject_tag)
        .bind(entry.action)
        .bind(entry.document_id)
        .bind(entry.node)
        .bind(entry.ip)
        .bind(entry.result)
        .bind(entry.detail)
        .bind(entry.request_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Count of audit rows for an action — used by tests and, later, ops
    /// tooling. Read-only.
    pub async fn audit_action_count(&self, action: &str) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?1")
            .bind(action)
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("n"))
    }

    /// Direct pool access for integration tests and ops tooling; prefer the
    /// typed methods above for service code.
    pub fn pool(&self) -> &Pool<Sqlite> {
        &self.pool
    }
}

#[cfg(test)]
#[path = "manifest_kind_tests.rs"]
mod kind_tests;
#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;
