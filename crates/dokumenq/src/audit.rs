//! Audit-row helpers (DESIGN.md §5.5). Every operation — authorize mint,
//! upload, byte GET/PUT/HEAD, document CRUD, admin ops, and *failed*
//! validations — is audited with app, subject_tag, action, doc, node, IP,
//! timestamp, result, and the correlating `request_id` (§6: the same ULID
//! the response carries as `X-Request-Id`, so service rows join with nginx
//! and operator tooling). Append-only (AGENTS.md): these helpers only ever
//! INSERT.
//!
//! Shared by the HTTP subdomains (authorize, byte path, documents CRUD):
//! callers that depend on the row propagate the error (fail-closed, §5.5);
//! everything else wraps [`audit_best_effort`].

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::http::AppState;
use crate::manifest::{AuditEntry, StoreError};

/// Per-request audit context (§5.5): the client address (rate-limit and
/// audit identity, §5.10 — never an authorization input) and the request
/// correlation id (§6). Background work (the GC sweep) writes rows with
/// `request_id: None`; its rows are still append-only audit rows.
#[derive(Debug, Clone, Default)]
pub(crate) struct RequestCtx {
    pub ip: Option<String>,
    pub request_id: Option<String>,
}

impl RequestCtx {
    /// Builds the context from request parts: the §2.5.1/§5.10 client
    /// address — the per-IP gate's resolution parked in the extensions as
    /// [`crate::client_ip::ResolvedClientIp`] is THE source when the gate
    /// ran (the limiter keyed on the same value); surfaces the gate never
    /// saw, the admin listener above all (§2.5.2), audit their TCP peer,
    /// which IS the client there — plus the request id the §6 middleware
    /// inserted.
    pub(crate) fn from_parts(parts: &Parts) -> Self {
        let ip = match parts.extensions.get::<crate::client_ip::ResolvedClientIp>() {
            Some(crate::client_ip::ResolvedClientIp(ip)) => Some(ip.to_string()),
            None => parts
                .extensions
                .get::<ConnectInfo<std::net::SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip().to_string()),
        };
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .map(|RequestId(rid)| rid.to_string());
        Self { ip, request_id }
    }
}

/// The §6 request-correlation id: a ULID minted per request by the
/// middleware, echoed as `X-Request-Id`, and copied into every audit row
/// the request produces (§5.5). Inserted into the request extensions.
#[derive(Debug, Clone)]
pub(crate) struct RequestId(pub(crate) String);

/// Handler-side extractor form of [`RequestCtx`] (§5.5): builds the audit
/// context from the request parts the middleware and listener populated.
/// Infallible — a request that somehow reaches a handler without the
/// middleware's extensions still audits, with the missing field omitted
/// from the row rather than the operation going unaudited.
pub(crate) struct AuditCtx(pub(crate) RequestCtx);

impl FromRequestParts<std::sync::Arc<AppState>> for AuditCtx {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &std::sync::Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(RequestCtx::from_parts(parts)))
    }
}

/// Appends an audit row (§5.5). Callers that depend on the row — the mint,
/// byte GET, and document delete/restore, per §5.5/§6 fail-closed —
/// propagate the error; everything else wraps this in [`audit_best_effort`].
pub(crate) async fn audit(
    state: &AppState,
    ctx: &RequestCtx,
    app_id: Option<&str>,
    subject_tag: Option<&str>,
    action: &str,
    document_id: Option<&str>,
    result: &str,
) -> Result<(), StoreError> {
    let entry = AuditEntry {
        node: &state.config.node_id,
        app_id,
        subject_tag,
        action,
        document_id,
        ip: ctx.ip.as_deref(),
        request_id: ctx.request_id.as_deref(),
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
    ctx: &RequestCtx,
    app_id: Option<&str>,
    subject_tag: Option<&str>,
    action: &str,
    document_id: Option<&str>,
    result: &str,
) {
    if let Err(e) = audit(state, ctx, app_id, subject_tag, action, document_id, result).await {
        tracing::warn!(action, error = %e, "audit write failed");
    }
}
