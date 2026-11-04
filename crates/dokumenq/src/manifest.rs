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
/// never leaves this module; lookups go by hash.
#[derive(Debug, Clone, FromRow)]
pub struct AppCredential {
    pub app_id: String,
    pub max_upload_bytes: Option<i64>,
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

/// A completed upload to record (§3.2 `documents` + `object_refs`).
/// `owner_subject` carries the signed-URL subject_tag — the byte path only
/// ever sees the tag (§2.4 keeps raw subjects out of URLs).
#[derive(Debug, Clone)]
pub struct NewDocument<'a> {
    pub id: &'a str,
    pub app_id: &'a str,
    pub collection: Option<&'a str>,
    pub owner_subject_tag: &'a str,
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
            "SELECT app_id, max_upload_bytes FROM app_credentials
             WHERE secret_hash = ?1 AND revoked_at IS NULL",
        )
        .bind(secret_hash)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Registers a credential. Only the SHA-256 hash of the secret is
    /// stored — the plaintext exists solely in the registration response
    /// (§2.3, §6).
    pub async fn insert_app_credential(
        &self,
        app_id: &str,
        secret_hash: &str,
        now_unix: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO app_credentials (app_id, secret_hash, created_at)
             VALUES (?1, ?2, ?3)",
        )
        .bind(app_id)
        .bind(secret_hash)
        .bind(now_unix)
        .execute(&self.pool)
        .await?;
        Ok(())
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
            "INSERT INTO documents (id, app_id, collection, owner_subject, filename, mime, size,
                                   sha256, home_node, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(doc.id)
        .bind(doc.app_id)
        .bind(doc.collection)
        .bind(doc.owner_subject_tag)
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
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip, result)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(util::unix_now())
        .bind(audit.app_id)
        .bind(audit.subject_tag)
        .bind(audit.action)
        .bind(audit.document_id)
        .bind(audit.node)
        .bind(audit.ip)
        .bind(audit.result)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Appends an audit row (§5.5). Failures are reported to the caller so
    /// handlers can log them without masking the original outcome.
    pub async fn audit(&self, entry: AuditEntry<'_>) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip, result)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(util::unix_now())
        .bind(entry.app_id)
        .bind(entry.subject_tag)
        .bind(entry.action)
        .bind(entry.document_id)
        .bind(entry.node)
        .bind(entry.ip)
        .bind(entry.result)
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
mod tests {
    use super::*;

    async fn temp_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("manifest").join("dokumenq.db");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        let store = Store::open(&db, 2).await.unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn migrations_create_design_tables_in_wal_mode() {
        let (_dir, store) = temp_store().await;
        let mode: String = sqlx::query("PRAGMA journal_mode")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("journal_mode");
        assert_eq!(mode, "wal");

        for table in [
            "documents",
            "object_refs",
            "app_credentials",
            "read_grants",
            "signed_url_nonce",
            "audit_log",
        ] {
            let n: i64 = sqlx::query(
                "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = ?1",
            )
            .bind(table)
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("n");
            assert_eq!(n, 1, "table {table} must exist");
        }
    }

    #[tokio::test]
    async fn readiness_probe_acquires_write_lock_without_mutating() {
        let (_dir, store) = temp_store().await;
        store.readiness().await.unwrap();
        assert_eq!(store.audit_action_count("anything").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn app_credential_round_trip_and_revocation() {
        let (_dir, store) = temp_store().await;
        store
            .insert_app_credential("app_a", "hash-a", 1_000)
            .await
            .unwrap();
        store
            .insert_app_credential("app_b", "hash-b", 1_000)
            .await
            .unwrap();

        let found = store
            .find_active_app_by_secret_hash("hash-a")
            .await
            .unwrap()
            .expect("active app");
        assert_eq!(found.app_id, "app_a");
        assert!(
            store
                .find_active_app_by_secret_hash("hash-x")
                .await
                .unwrap()
                .is_none()
        );

        // Revocation is a timestamp (§2.3); revoked credentials stop matching.
        sqlx::query("UPDATE app_credentials SET revoked_at = 2_000 WHERE app_id = 'app_a'")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store
                .find_active_app_by_secret_hash("hash-a")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn audit_is_append_only_and_counts() {
        let (_dir, store) = temp_store().await;
        store
            .audit(AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag"),
                action: "authorize.mint",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
            })
            .await
            .unwrap();
        store
            .audit(AuditEntry {
                node: "n1",
                action: "authorize.reject",
                result: "unauthorized",
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(store.audit_action_count("authorize.mint").await.unwrap(), 1);
        assert_eq!(
            store.audit_action_count("authorize.reject").await.unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn document_existence_is_app_scoped() {
        let (_dir, store) = temp_store().await;
        sqlx::query(
            "INSERT INTO documents (id, app_id, owner_subject, filename, mime, size, sha256, home_node, created_at)
             VALUES ('doc1', 'app_a', 'subject', 'f.txt', 'text/plain', 1, 'aa', 'n1', 1)",
        )
        .execute(&store.pool)
        .await
        .unwrap();
        assert!(store.document_exists("app_a", "doc1").await.unwrap());
        // Foreign app: 404-equivalent, no existence leak (§2.3).
        assert!(!store.document_exists("app_b", "doc1").await.unwrap());
    }

    #[tokio::test]
    async fn live_document_lookup_is_app_scoped_and_hides_deletions() {
        let (_dir, store) = temp_store().await;
        store
            .record_upload(
                NewDocument {
                    id: "doc1",
                    app_id: "app_a",
                    collection: Some("vault"),
                    owner_subject_tag: "tag1",
                    filename: "f.txt",
                    mime: "text/plain",
                    size: 3,
                    sha256: &"a".repeat(64),
                    home_node: "n1",
                    created_at: 1_000,
                },
                AuditEntry {
                    node: "n1",
                    app_id: Some("app_a"),
                    subject_tag: Some("tag1"),
                    action: "object.put",
                    document_id: Some("doc1"),
                    ip: Some("127.0.0.1"),
                    result: "ok",
                },
            )
            .await
            .unwrap();

        let meta = store
            .find_live_document("app_a", "doc1")
            .await
            .unwrap()
            .expect("live document");
        assert_eq!(meta.id, "doc1");
        assert_eq!(meta.mime, "text/plain");
        assert_eq!(meta.size, 3);
        assert_eq!(meta.sha256, "a".repeat(64));
        assert_eq!(meta.filename, "f.txt");

        // Foreign app → none (§2.3 no-existence-leak).
        assert!(
            store
                .find_live_document("app_b", "doc1")
                .await
                .unwrap()
                .is_none()
        );
        // Soft-deleted → none.
        sqlx::query("UPDATE documents SET deleted_at = 2_000 WHERE id = 'doc1'")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store
                .find_live_document("app_a", "doc1")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn record_upload_commits_documents_refs_and_audit_atomically() {
        let (_dir, store) = temp_store().await;
        let sha = "c".repeat(64);
        store
            .record_upload(
                NewDocument {
                    id: "doc1",
                    app_id: "app_a",
                    collection: None,
                    owner_subject_tag: "tag1",
                    filename: "f.bin",
                    mime: "application/octet-stream",
                    size: 10,
                    sha256: &sha,
                    home_node: "n1",
                    created_at: 1_000,
                },
                AuditEntry {
                    node: "n1",
                    app_id: Some("app_a"),
                    subject_tag: Some("tag1"),
                    action: "object.put",
                    document_id: Some("doc1"),
                    ip: Some("127.0.0.1"),
                    result: "ok",
                },
            )
            .await
            .unwrap();

        let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE sha256 = ?1")
            .bind(&sha)
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(refs, 1, "refcount by sha (§3.2)");
        assert_eq!(store.audit_action_count("object.put").await.unwrap(), 1);
        let owner: String = sqlx::query("SELECT owner_subject FROM documents WHERE id = 'doc1'")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("owner_subject");
        assert_eq!(owner, "tag1", "byte path records the subject_tag (§2.4)");
        let collection: Option<String> =
            sqlx::query("SELECT collection FROM documents WHERE id = 'doc1'")
                .fetch_one(&store.pool)
                .await
                .unwrap()
                .get("collection");
        assert_eq!(collection, None);
        assert!(store.document_id_taken("doc1").await.unwrap());
        assert!(!store.document_id_taken("doc2").await.unwrap());
    }

    /// R2-A1: the documents PK is the authoritative replay guard — a second
    /// record for the same doc_id (even after soft-delete) maps to the typed
    /// [`StoreError::DuplicateDocument`], and the loser's partial writes roll
    /// back so the winner's row stays untouched.
    #[tokio::test]
    async fn record_upload_maps_a_pk_collision_to_a_typed_duplicate() {
        let (_dir, store) = temp_store().await;
        let sha = "d".repeat(64);
        let doc = NewDocument {
            id: "doc1",
            app_id: "app_a",
            collection: None,
            owner_subject_tag: "tag1",
            filename: "f.bin",
            mime: "application/octet-stream",
            size: 4,
            sha256: &sha,
            home_node: "n1",
            created_at: 1_000,
        };
        store
            .record_upload(
                doc.clone(),
                AuditEntry {
                    node: "n1",
                    app_id: Some("app_a"),
                    subject_tag: Some("tag1"),
                    action: "object.put",
                    document_id: Some("doc1"),
                    ip: Some("127.0.0.1"),
                    result: "ok",
                },
            )
            .await
            .unwrap();

        // The concurrent loser (fresh audit entry, different bytes path) hits
        // the PK: typed duplicate, not a query error.
        let err = store
            .record_upload(
                doc,
                AuditEntry {
                    node: "n1",
                    app_id: Some("app_a"),
                    subject_tag: Some("tag2"),
                    action: "object.put",
                    document_id: Some("doc1"),
                    ip: Some("127.0.0.1"),
                    result: "ok",
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::DuplicateDocument), "{err:?}");
        // Winner intact; loser wrote nothing.
        assert_eq!(store.audit_action_count("object.put").await.unwrap(), 1);
        let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(refs, 1);
        // The guard predicate mirrors the PK: soft-deleted ids stay taken.
        sqlx::query("UPDATE documents SET deleted_at = 2_000 WHERE id = 'doc1'")
            .execute(&store.pool)
            .await
            .unwrap();
        assert!(
            store.document_id_taken("doc1").await.unwrap(),
            "soft-deleted ids remain taken (R2-A1)"
        );
    }

    /// §5.5 fail-closed for the byte-PUT completion: if the audit INSERT
    /// fails, the whole upload record rolls back — no unaudited manifest row.
    #[tokio::test]
    async fn record_upload_rolls_back_when_audit_fails() {
        let (_dir, store) = temp_store().await;
        sqlx::query("DROP TABLE audit_log")
            .execute(&store.pool)
            .await
            .unwrap();
        let err = store
            .record_upload(
                NewDocument {
                    id: "doc1",
                    app_id: "app_a",
                    collection: None,
                    owner_subject_tag: "tag1",
                    filename: "f.bin",
                    mime: "application/octet-stream",
                    size: 1,
                    sha256: &"a".repeat(64),
                    home_node: "n1",
                    created_at: 1_000,
                },
                AuditEntry::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Query(_)));
        let docs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM documents")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(docs, 0, "manifest row must roll back with the audit");
        let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(refs, 0, "object_refs row must roll back with the audit");
    }

    #[tokio::test]
    async fn upload_cap_lookup_ignores_revocation() {
        let (_dir, store) = temp_store().await;
        sqlx::query(
            "INSERT INTO app_credentials (app_id, secret_hash, max_upload_bytes, created_at, revoked_at)
             VALUES ('app_a', 'hash', 4321, 1, 2)",
        )
        .execute(&store.pool)
        .await
        .unwrap();
        // Revoked credential still answers the cap lookup: in-flight signed
        // PUTs must complete within TTL (§2.3 revocation stops authorize).
        assert_eq!(
            store.find_app_upload_cap("app_a").await.unwrap(),
            AppUploadCap::Row(Some(4321))
        );
        sqlx::query("UPDATE app_credentials SET max_upload_bytes = NULL WHERE app_id = 'app_a'")
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(
            store.find_app_upload_cap("app_a").await.unwrap(),
            AppUploadCap::Row(None),
            "no override → config default applies"
        );
        assert_eq!(
            store.find_app_upload_cap("app_z").await.unwrap(),
            AppUploadCap::Missing,
            "missing credential row is distinguishable from no override"
        );
    }
}
