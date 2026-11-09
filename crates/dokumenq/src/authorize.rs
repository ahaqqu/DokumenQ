//! The §6 `/v1/authorize` handler and its intent validation (DESIGN.md
//! §2.4, §2.6, §3.2, §5.5, §6): verify token → per-app rate limit →
//! validate intent → mint → **reserve quota** (§2.3 A7, PUT intents) →
//! audit the mint fail-closed. Extracted from `http.rs` (the B1 split) as
//! its own HTTP subdomain in the byte_endpoints precedent.
//!
//! OQ-3(i) (issue #23): a `put` intent MAY bind the key the client already
//! chose (the offline queue's enqueue-time id) — validated against the
//! [`crate::canonical::normalize_client_doc_id`] grammar and minted for
//! THAT key; absent, a fresh ULID is minted as before (§4.1). A key the
//! app already holds reserves no quota — see
//! [`crate::manifest::ReserveOutcome::DocumentExists`]; the byte path stays
//! create-only and the replay guard's digest payload (§3.3 step 5) is what
//! reconciles a retry.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::app_auth::{AppAction, AppIdentity};
use crate::audit::{audit, audit_best_effort};
use crate::canonical::{normalize_client_doc_id, normalize_subject_field, valid_canonical_field};
use crate::error::ApiError;
use crate::http::AppState;
use crate::manifest::AppCredential;
use crate::rate_limit::Surface;
use crate::signing::{Disposition, Method};
use crate::signing::{MintRequest, SignedUrl};
use crate::upload::upload_cap;
use crate::util;

/// R3-B4 marker: `/v1/authorize`'s reject-row label (§5.5) and its §5.7
/// per-IP surface, consumed by [`crate::app_auth::AppIdentity`].
pub(crate) struct AuthorizeAction;

impl AppAction for AuthorizeAction {
    const REJECT_ACTION: &'static str = "authorize.reject";
    const SURFACE: Surface = Surface::Authorize;
}

/// `POST /v1/authorize` (§2.4, §6): verify token → validate intent → mint a
/// short-TTL signed URL → audit the mint. The per-IP gate and the
/// authentication (with its reject row) live in the [`AppIdentity`]
/// extractor (R3-B4).
pub(crate) async fn authorize(
    State(state): State<Arc<AppState>>,
    identity: AppIdentity<AuthorizeAction>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let AppIdentity {
        credential, ctx, ..
    } = identity;

    // §5.7: the per-app authorize bucket (default 60/min), keyed on the
    // authenticated app_id. Runs after the per-IP gate (AppIdentity) and
    // before any intent validation; a tripped bucket is a bare typed 429
    // with Retry-After and writes no audit row (R2-A4).
    state
        .limiter
        .check_authorize_app(&credential.app_id, util::unix_now())
        .map_err(ApiError::TooManyRequests)?;

    match authorize_intent(&state, &credential, &body).await {
        Ok(minted) => {
            // §5.5/§2.4: the mint row carries the subject_tag so audit can
            // correlate without raw identifiers (the tag is already in hand
            // on the minted URL).
            //
            // Fail-closed (§5.5): the row must exist before the URL is
            // handed out. The mint is not yet consumed by anyone, so a
            // failed audit INSERT fails the request rather than minting an
            // unaudited URL.
            audit(
                &state,
                &ctx,
                Some(&credential.app_id),
                Some(&minted.subject_tag),
                "authorize.mint",
                Some(&minted.doc_id),
                "ok",
            )
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "mint audit write failed; failing closed (§5.5)");
                ApiError::Unavailable("service temporarily unavailable")
            })?;
            Ok((
                StatusCode::OK,
                Json(json!({
                    "url": minted.url,
                    "doc_id": minted.doc_id,
                    "expires_at": minted.expires_at,
                    "node": minted.node,
                })),
            )
                .into_response())
        }
        Err(e) => {
            audit_best_effort(
                &state,
                &ctx,
                Some(&credential.app_id),
                None,
                "authorize.reject",
                None,
                e.rejection_result(),
            )
            .await;
            Err(e)
        }
    }
}

/// Accepted authorize intent (§6). `collection` and `sha256` ride inside the
/// signed URL's canonical string (`c=`/`s=`) so the signed-PUT completion
/// can record/verify them; `disposition` rides as the signed `d=` parameter
/// honored by signed GETs (§6).
#[derive(Debug, Deserialize)]
pub struct AuthorizeRequest {
    pub method: Method,
    pub doc_id: Option<String>,
    pub size: Option<u64>,
    pub mime: Option<String>,
    pub collection: Option<String>,
    pub sha256: Option<String>,
    pub subject: String,
    pub ttl: Option<u64>,
    pub single_use: Option<bool>,
    pub disposition: Option<String>,
}

async fn authorize_intent(
    state: &AppState,
    credential: &AppCredential,
    body: &[u8],
) -> Result<SignedUrl, ApiError> {
    let req: AuthorizeRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid request body: {e}")))?;
    if req.single_use == Some(true) {
        // Single-use signed URLs are off in v1 (§9 Q7); the per-app switch
        // is not wired yet.
        return Err(ApiError::BadRequest("single_use is disabled in v1".into()));
    }
    // §1/§3.2/§5.5: one subject normalization for every surface (R5-A2) —
    // the byte path's tag is derived from the SAME normalized value the
    // app-token upload stores and the list filter matches.
    let subject = normalize_subject_field(&req.subject).ok_or_else(|| {
        ApiError::BadRequest(
            "subject is required (non-empty, at most 128 bytes, no control characters)".into(),
        )
    })?;
    let disposition = match req.disposition.as_deref() {
        None | Some("attachment") => Disposition::Attachment,
        Some("inline") => Disposition::Inline,
        Some(_) => {
            return Err(ApiError::BadRequest(
                "disposition must be inline or attachment".into(),
            ));
        }
    };
    let collection = req.collection.as_deref().map(str::trim);
    if let Some(collection) = collection
        && !valid_canonical_field(collection)
    {
        return Err(ApiError::BadRequest("collection is not acceptable".into()));
    }
    let declared_sha = req.sha256.as_deref().map(str::trim).map(|s| {
        let lowered = s.to_ascii_lowercase();
        if lowered.len() != 64 || !lowered.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ApiError::BadRequest(
                "sha256 must be a 64-character hex digest".into(),
            ));
        }
        Ok(lowered)
    });
    let declared_sha = match declared_sha {
        Some(v) => Some(v?),
        None => None,
    };

    // §2.4 amendment-1 descriptor: a PUT intent carries the byte length and
    // the declared mime, both SIGNED into the URL so the browser cannot
    // widen them (§2.6). The mime runs through the ONE §5.3 allowlist here —
    // aliases normalize (image/jpg → image/jpeg), and a non-allowlisted
    // declaration is rejected before anything is minted.
    let (size, mime) = match req.method {
        Method::Put => {
            // §7.3/§7.5: above the disk watermark, new uploads are refused
            // BEFORE any lease or mint — a full disk is a clean 503 (the
            // handler's reject row already carries it), not a half-written
            // object and a 500 storm.
            if state.disk.exceeded() {
                return Err(ApiError::Unavailable("service temporarily unavailable"));
            }
            let size = req
                .size
                .ok_or_else(|| ApiError::BadRequest("size is required for put".into()))?;
            let (_, mime) = match crate::upload::resolve_declared(req.mime.as_deref()) {
                Ok(resolved) => resolved,
                Err(crate::upload::DeclaredRejection::Missing) => {
                    return Err(ApiError::BadRequest("mime is required for put".into()));
                }
                Err(crate::upload::DeclaredRejection::Unsupported) => {
                    return Err(ApiError::UnsupportedMediaType("unsupported media type"));
                }
            };
            // Per-object cap (§2.3). The aggregate quota reserve/settle is
            // the quota slice's subject (§2.3, A7).
            if size > upload_cap(&credential.max_upload_bytes, &state.config) {
                return Err(ApiError::PayloadTooLarge("size exceeds the upload cap"));
            }
            (Some(size), Some(mime))
        }
        Method::Get => {
            if req.size.is_some() || req.mime.is_some() {
                // A GET has no body to enforce a descriptor against; the
                // fields are PUT-only on the wire.
                return Err(ApiError::BadRequest(
                    "size and mime are PUT-only fields".into(),
                ));
            }
            (None, None)
        }
    };

    let doc_id = match req.method {
        Method::Put => {
            // §4.1 / OQ-3(i) of the offline sync spec (issue #23): a put
            // intent MAY bind the key the client already chose — the
            // offline queue's enqueue-time UUID — so a retried upload
            // re-derives the SAME document instead of minting a duplicate
            // (the byte path stays create-only: an existing key reconciles
            // through the 409 digest payload, §3.3 step 5). Absent, the id
            // is a fresh ULID minted at authorize time (§4.1, unchanged).
            // A malformed key is a typed 400 — never a 404, never silently
            // replaced. No app-ownership check happens here: a key held by
            // ANOTHER app must stay indistinguishable from a fresh one at
            // authorize time (§2.3) — the existence signal lives at the
            // byte path's 409.
            match req.doc_id.as_deref() {
                Some(raw) => normalize_client_doc_id(raw).ok_or_else(|| {
                    ApiError::BadRequest(
                        "doc_id must be a 26-character Crockford ULID or a 36-character UUID"
                            .into(),
                    )
                })?,
                None => util::new_ulid(),
            }
        }
        Method::Get => {
            let doc_id = req
                .doc_id
                .as_deref()
                .filter(|d| !d.is_empty())
                .ok_or_else(|| ApiError::BadRequest("doc_id is required for get".into()))?;
            // App-scoped lookup: a foreign app's document is 404 (§2.3).
            if !state
                .store
                .document_exists(&credential.app_id, doc_id)
                .await?
            {
                return Err(ApiError::NotFound("document not found"));
            }
            doc_id.to_string()
        }
    };

    let minted = state
        .signer
        .mint(
            MintRequest {
                method: req.method,
                doc_id: &doc_id,
                app_id: &credential.app_id,
                subject,
                ttl_secs: req.ttl,
                jti: None,
                collection,
                sha256: declared_sha.as_deref(),
                size,
                mime: mime.as_deref(),
                disposition,
            },
            util::unix_now(),
        )
        // Mint inputs are validated fail-closed (§2.4 canonical string);
        // the client-supplied ones are pre-validated above, so a rejection
        // here is a bad request.
        .map_err(|_| ApiError::BadRequest("request fields are not acceptable".into()))?;

    // §2.3 A7 quota reservation — reserve-at-mint: the signed descriptor
    // size is leased BEFORE the URL is handed out, so concurrent uploads
    // cannot overshoot the limit between check and commit; the PUT
    // completion settles the lease (record_upload). Mint runs first (pure
    // computation) so a mint failure never leaks a lease.
    if req.method == Method::Put {
        let declared_size = size.unwrap_or_default();
        match state
            .store
            .reserve_quota(
                &credential.app_id,
                &minted.doc_id,
                i64::try_from(declared_size).unwrap_or(i64::MAX),
                util::unix_now(),
            )
            .await?
        {
            crate::manifest::ReserveOutcome::Reserved
            | crate::manifest::ReserveOutcome::Unlimited => {}
            // OQ-3(i) own-document exclusion (issue #23): the app already
            // holds this doc_id, so the replay guard will answer the
            // reconcile 409 and no lease is taken — a retried upload must
            // not pay its own size twice. The exclusion is app-scoped at
            // the store, so a foreign-held key still reserves (and 413s)
            // exactly like a fresh one.
            crate::manifest::ReserveOutcome::DocumentExists => {}
            // A9: quota rejections are the uniform 413 — same envelope the
            // per-object cap answers.
            crate::manifest::ReserveOutcome::BytesExceeded { .. }
            | crate::manifest::ReserveOutcome::ObjectsExceeded { .. } => {
                return Err(ApiError::PayloadTooLarge("quota exceeded"));
            }
            // No credential row — corrupt state (the authenticated lookup
            // just returned it); fail closed like the byte path's pre-check.
            crate::manifest::ReserveOutcome::AppUnknown => {
                tracing::error!(app_id = %credential.app_id, "credential row missing at reserve");
                return Err(ApiError::Unavailable("service temporarily unavailable"));
            }
        }
    }
    Ok(minted)
}
