//! The §5.5 audit store surface: the append-only `audit_log` INSERT path
//! (AGENTS.md: the audit log is append-only — an INSERT path and nothing
//! else) and the read-only action counter used by tests and ops tooling.
//! Split out of `manifest.rs` (issue #29, the byte_endpoints file-split
//! precedent): pure code movement, every item still reachable at
//! `crate::manifest::*` via the parent's re-exports.

use sqlx::Row;

use super::{Store, StoreError};
use crate::util;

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

impl Store {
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
}
