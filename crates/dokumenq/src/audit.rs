//! Audit-row helpers (DESIGN.md §5.5). Every operation — authorize mint,
//! upload, byte GET/PUT, document CRUD, admin ops, and *failed* validations
//! — is audited with app, subject_tag, action, doc, node, IP, timestamp,
//! result. Append-only (AGENTS.md): these helpers only ever INSERT.
//!
//! Shared by the HTTP subdomains (authorize, byte path, documents CRUD):
//! callers that depend on the row propagate the error (fail-closed, §5.5);
//! everything else wraps [`audit_best_effort`].

use crate::http::AppState;
use crate::manifest::{AuditEntry, StoreError};

/// Appends an audit row (§5.5). Callers that depend on the row — the mint,
/// byte GET, and document delete, per §5.5/§6 fail-closed — propagate the
/// error; everything else wraps this in [`audit_best_effort`].
pub(crate) async fn audit(
    state: &AppState,
    app_id: Option<&str>,
    subject_tag: Option<&str>,
    action: &str,
    document_id: Option<&str>,
    ip: Option<&str>,
    result: &str,
) -> Result<(), StoreError> {
    let entry = AuditEntry {
        node: &state.config.node_id,
        app_id,
        subject_tag,
        action,
        document_id,
        ip,
        result,
        detail: None,
    };
    state.store.audit(entry).await
}

/// Best-effort audit write for paths whose outcome is already fixed: a
/// rejection has already failed closed, app registration has already
/// committed its credential, and a list response is an enumeration the
/// requesting app is entitled to — a lost row is a warn, never a changed
/// response (§5.5).
pub(crate) async fn audit_best_effort(
    state: &AppState,
    app_id: Option<&str>,
    subject_tag: Option<&str>,
    action: &str,
    document_id: Option<&str>,
    ip: Option<&str>,
    result: &str,
) {
    if let Err(e) = audit(state, app_id, subject_tag, action, document_id, ip, result).await {
        tracing::warn!(action, error = %e, "audit write failed");
    }
}
