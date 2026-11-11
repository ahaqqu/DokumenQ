//! SQLite manifest store (DESIGN.md §3.2) — WAL mode, schema evolved via
//! ordered, checked-in migrations. All manifest access goes through this
//! module: it is the internal store interface that keeps the door open for a
//! future Postgres reimplementation (§3.2 upgrade path note).
//!
//! The audit log is append-only (AGENTS.md): this module exposes an INSERT
//! path and nothing else for `audit_log`.
//!
//! Layout (issue #29, the byte_endpoints file-split precedent — pure code
//! movement: every public type and method stays reachable at
//! `crate::manifest::*` through the re-exports below, so callers and tests
//! are unchanged):
//!
//! - `manifest/apps` — app registry and policy (§2.3, §2.6, §5.4, §6 admin)
//! - `manifest/quota` — the §2.3 A7 upload-quota lease lifecycle and cap
//! - `manifest/documents` — document records: lookups, list, soft delete,
//!   restore
//! - `manifest/gc` — the GC sweep's store surface (§3.2, §3.3, §9 Q6, §7.3)
//! - `manifest/audit` — the §5.5 append-only audit INSERT surface
//! - here — pool/migration setup, connection/transaction plumbing,
//!   readiness, `pool()`

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Pool, Sqlite};
use thiserror::Error;

mod apps;
mod audit;
mod documents;
mod gc;
mod quota;

pub use apps::{AppAdminView, AppCredential, AppPolicyUpdate, DataClass, NewAppCredential};
pub use audit::AuditEntry;
pub use documents::{
    DocumentMeta, DocumentRecord, ListFilter, RestoreOutcome, SoftDeleteOutcome, SubjectKind,
};
pub use gc::GcCandidate;
pub use quota::{AppUploadCap, NewDocument, RESERVATION_TTL_SECS, ReserveOutcome};

/// Test-only scope keep: the `kind_tests`/`tests` children below reach the
/// `Row` trait through this module's glob-visible imports (`use super::*`)
/// and must stay untouched (issue #29 — tests unchanged). The split moved
/// the non-test users into the submodules, so this import exists only under
/// `cfg(test)` to keep serving them.
#[cfg(test)]
use sqlx::Row;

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
