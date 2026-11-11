//! App-token authentication (DESIGN.md §2.3, §6). App-token endpoints
//! (authorize, documents CRUD) resolve the `Authorization: Bearer <app
//! secret>` to its credential via SHA-256 hash lookup — the plaintext
//! secret never leaves this function, lookups go by hash, and revoked
//! credentials never authenticate.
//!
//! Shared by the HTTP subdomains. Unlike the byte path's
//! [`crate::byte_endpoints::VerifiedByteToken`] extractor, app-token
//! authentication has no uniform-response requirement: its rejection is a
//! typed 401, which happens before any document lookup and therefore leaks
//! nothing about document existence (§2.3).
//!
//! The [`AppIdentity`]/[`DocIdentity`] extractors are the auth subdomain's
//! HTTP face (R3-B4): every app-token handler used to repeat the same
//! connect-info → authenticate → reject-row preamble; now the extractor
//! performs, in order, the §5.7 per-IP gate (a tripped bucket is a bare
//! 429 that writes no audit row, R2-A4) and the authentication (a failure
//! writes exactly the reject row the handlers wrote by hand, §5.5).

use std::marker::PhantomData;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};

use crate::audit::{RequestCtx, audit_best_effort};
use crate::error::ApiError;
use crate::http::AppState;
use crate::manifest::AppCredential;
use crate::rate_limit::{Surface, gate_ip};
use crate::util;

/// Per-endpoint policy for the identity extractors (R3-B4): the consumer
/// declares the reject-row action label (§5.5) and which per-IP surface its
/// route belongs to (§5.7), so the shared extractor writes rows identical
/// to the ones the handlers previously wrote by hand.
pub(crate) trait AppAction {
    /// Audit action for the auth-failure reject row (§5.5).
    const REJECT_ACTION: &'static str;
    /// Which §5.7 per-IP surface the route sits on.
    const SURFACE: Surface;
}

/// Resolves the app credential from the bearer secret (§6: Authorization:
/// Bearer <app secret>). Unknown or revoked → 401 (§2.3).
pub(crate) async fn authenticate_app(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<AppCredential, ApiError> {
    let token = bearer(headers).ok_or(ApiError::Unauthorized("missing app token"))?;
    let secret_hash = util::sha256_hex(token.as_bytes());
    state
        .store
        .find_active_app_by_secret_hash(&secret_hash)
        .await?
        .ok_or(ApiError::Unauthorized("invalid app token"))
}

/// Extracts the bearer token value from an Authorization header (§6).
/// Shared by app-token authentication and the admin-token gate.
pub(crate) fn bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// The §5.7 per-IP gate (via [`crate::rate_limit::gate_ip`], R4-B1) plus
/// authentication, shared by both identity extractors. `doc_id` binds the
/// (bounded) route segment into the auth-failure reject row on doc-scoped
/// routes, exactly as the handlers used to. The rejection rides boxed
/// (`Response` is a large type and this is a free function, not a trait
/// method with a fixed signature).
async fn resolve_app<A: AppAction>(
    parts: &mut Parts,
    state: &Arc<AppState>,
    doc_id: Option<&str>,
) -> Result<(AppCredential, RequestCtx), Box<Response>> {
    // §5.7: the per-IP bucket runs before authentication, so unauthenticated
    // floods are throttled before they can write any reject-audit row
    // (R2-A4: reject rows were unbounded per unauthenticated request — this
    // gate is what bounds them). A tripped bucket is a bare typed 429 with
    // Retry-After; no audit row. The gate parked the §2.5.1 resolution in
    // the extensions — the one channel it travels by — and `from_parts`
    // reads it back, so the reject rows key on the same address the bucket
    // did (the TCP peer is the fallback).
    gate_ip(parts, state, A::SURFACE).await?;
    let ctx = RequestCtx::from_parts(parts);

    let credential = match authenticate_app(state, &parts.headers).await {
        Ok(credential) => credential,
        Err(e) => {
            // §5.5 reject row, best-effort: the rejection has already failed
            // closed, so a lost row is a warn, never a changed response.
            audit_best_effort(
                state,
                &ctx,
                None,
                None,
                A::REJECT_ACTION,
                doc_id.and_then(util::audit_bounded),
                e.rejection_result(),
            )
            .await;
            return Err(Box::new(e.into_response()));
        }
    };
    Ok((credential, ctx))
}

/// Authenticated identity for app-token routes without a `{doc_id}`
/// segment (`POST /v1/authorize`, `GET /v1/documents`).
pub(crate) struct AppIdentity<A: AppAction> {
    pub credential: AppCredential,
    pub ctx: RequestCtx,
    _action: PhantomData<A>,
}

impl<A: AppAction> FromRequestParts<Arc<AppState>> for AppIdentity<A> {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        let (credential, ctx) = resolve_app::<A>(parts, state, None)
            .await
            .map_err(|rejection| *rejection)?;
        Ok(Self {
            credential,
            ctx,
            _action: PhantomData,
        })
    }
}

/// Authenticated identity for app-token routes WITH a `{doc_id}` segment
/// (`GET`/`DELETE /v1/documents/{id}`): the segment rides along so
/// auth-failure reject rows keep carrying it (bounded through
/// [`crate::util::audit_bounded`]).
pub(crate) struct DocIdentity<A: AppAction> {
    pub credential: AppCredential,
    pub ctx: RequestCtx,
    pub doc_id: String,
    _action: PhantomData<A>,
}

impl<A: AppAction> FromRequestParts<Arc<AppState>> for DocIdentity<A> {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        // R4-A3: a Path rejection here IS reachable — a percent-encoded
        // segment that is not valid UTF-8 (e.g. /v1/documents/%FF) fails
        // Path's decoding. It is a client error, answered exactly as the
        // pre-extractor handlers answered it: a typed 400, with no state
        // touched and no rows written.
        let Path(doc_id) = Path::<String>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::BadRequest("invalid path parameter".into()).into_response())?;
        let (credential, ctx) = resolve_app::<A>(parts, state, Some(&doc_id))
            .await
            .map_err(|rejection| *rejection)?;
        Ok(Self {
            credential,
            ctx,
            doc_id,
            _action: PhantomData,
        })
    }
}
