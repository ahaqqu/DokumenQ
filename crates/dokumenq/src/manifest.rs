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
    pub created_at: i64,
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
                                        quota_bytes, quota_objects, max_upload_bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(app.app_id)
        .bind(app.secret_hash)
        .bind(app.allowed_origins_json)
        .bind(app.data_class.as_str())
        .bind(app.quota_bytes)
        .bind(app.quota_objects)
        .bind(app.max_upload_bytes)
        .bind(app.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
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
                    max_upload_bytes, created_at, revoked_at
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

    /// Whether any document — live *or* soft-deleted — already uses this
    /// doc_id, regardless of app (doc_id is the global primary key, so the
    /// predicate mirrors the PK exactly: soft-deleted rows keep the id
    /// reserved; R2-A1). Guards the signed-PUT path against replayed URLs:
    /// a second upload for the same id must be rejected, never silently
    /// overwrite the first (§2.4 mints fresh ULIDs per authorize, so a
    /// duplicate is a replay). The check is advisory — the authoritative
    /// enforcement is the PK, mapped by [`Store::record_upload`] to
    /// [`StoreError::DuplicateDocument`] for the concurrent interleaving
    /// this pre-check cannot close.
    pub async fn document_id_taken(&self, doc_id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("SELECT 1 FROM documents WHERE id = ?1")
            .bind(doc_id)
            .fetch_optional(&self.pool)
            .await?
            .is_some())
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

    /// Lists soft-deleted documents past the GC grace window (§9 Q6, §7.3
    /// `DOKUMENQ_GC_GRACE_DAYS`), oldest deletion first — the grace window's
    /// anchor is `deleted_at` (the §6 DELETE timestamp), so a document is
    /// collectible exactly when `deleted_at <= cutoff`. Ordered deterministically
    /// by `(deleted_at, id)` so a bounded sweep makes monotonic progress and
    /// re-runs are resumable; at most `limit` rows are returned (the sweep's
    /// per-run bound).
    pub async fn list_expired_soft_deleted(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<Vec<GcCandidate>, StoreError> {
        Ok(sqlx::query_as::<_, GcCandidate>(
            "SELECT id, app_id, owner_subject, subject_kind, deleted_at
             FROM documents
             WHERE deleted_at IS NOT NULL AND deleted_at <= ?1
             ORDER BY deleted_at ASC, id ASC
             LIMIT ?2",
        )
        .bind(cutoff)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    /// How many soft-deleted documents are still past the grace window (§9
    /// Q6). Read-only; the sweep reports it so a bounded run can tell the
    /// operator to re-trigger.
    pub async fn count_expired_soft_deleted(&self, cutoff: i64) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM documents
             WHERE deleted_at IS NOT NULL AND deleted_at <= ?1",
        )
        .bind(cutoff)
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
    /// row created; audited"): the `documents` row, its `object_refs` row
    /// (refcount by sha256 — §3.2) and the §5.5 audit row commit in one
    /// transaction, so an upload can never be manifested without its audit
    /// row (§5.5 fail-closed, mirroring the mint rule from PR #6 A2).
    ///
    /// The subject shape is fixed at write time (`subject_kind`, R3-A1
    /// adjudication): the byte path records [`SubjectKind::SubjectTag`], the
    /// app-token upload records [`SubjectKind::Raw`] — read-time matching
    /// (list filter, audit-tag derivation) is then exact, never a shape
    /// guess.
    ///
    /// The `documents.id` primary key is the authoritative replay guard
    /// (R2-A1): two concurrent uploads of the same doc_id can both pass the
    /// advisory [`Store::document_id_taken`] pre-check, so the PK violation
    /// of the loser is mapped to [`StoreError::DuplicateDocument`] — the
    /// caller turns it into the typed conflict (409) with its own audit row,
    /// never a 500. Any other unique violation is impossible here: the
    /// `documents` insert runs first and the remaining tables carry no
    /// unique constraint the two inserts could collide on.
    pub async fn record_upload(
        &self,
        doc: NewDocument<'_>,
        audit: AuditEntry<'_>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "INSERT INTO documents (id, app_id, collection, owner_subject, subject_kind, filename,
                                   mime, size, sha256, home_node, created_at)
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
        .execute(&mut *tx)
        .await;
        if let Err(e) = &result
            && e.as_database_error()
                .is_some_and(|db| db.is_unique_violation())
        {
            // Typed replay outcome (R2-A1): the tx rolls back on return, the
            // caller reports the conflict and writes the loser's audit row.
            return Err(StoreError::DuplicateDocument);
        }
        result.map_err(StoreError::from)?;
        sqlx::query("INSERT INTO object_refs (app_id, document_id, sha256) VALUES (?1, ?2, ?3)")
            .bind(doc.app_id)
            .bind(doc.id)
            .bind(doc.sha256)
            .execute(&mut *tx)
            .await?;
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
