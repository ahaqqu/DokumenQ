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
}
