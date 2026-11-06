//! Thin HTTP layer (DESIGN.md §6, §9 Q1): axum handlers that delegate to the
//! signer, the manifest store, the object store, and the config — no
//! business logic lives here. This module owns the router and the
//! app-token endpoints (`/v1/authorize`, admin registration); the
//! signed-URL byte subdomain lives in [`crate::byte_endpoints`] (R2-B2).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::handler::Handler;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::app_auth::{AppAction, AppIdentity, bearer};
use crate::audit::{audit, audit_best_effort};
use crate::byte_endpoints;
use crate::canonical::{normalize_subject_field, valid_canonical_field};
use crate::config::{AdminToken, Config};
use crate::documents;
use crate::error::ApiError;
use crate::manifest::{AppCredential, Store};
use crate::rate_limit::{RateLimiter, Surface};
use crate::signing::{Disposition, Method, MintRequest, SignedUrl, Signer};
use crate::upload::upload_cap;
use crate::util;

/// `/v1/authorize` bodies are small JSON intents; a bound keeps oversized
/// request bodies from being buffered (§5.3 spirit). The byte endpoints use
/// their own streaming cap instead of this limit.
const AUTHORIZE_BODY_LIMIT: usize = 64 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Store,
    pub signer: Signer,
    pub admin_token: AdminToken,
    /// Content-addressed object store (§3.1, §5.4 baseline).
    pub objects: crate::storage::ObjectStore,
    /// §5.7 in-memory rate limiter (token buckets, LRU-capped).
    pub limiter: Arc<RateLimiter>,
}

/// Builds the §6 router. Unauthenticated surface: `GET /v1/healthz` plus the
/// signed-URL byte endpoints under `/v1/o` (§6 sanctions these; the listener
/// is loopback-bound and nginx restricts what it forwards, §5.8). The
/// explicit trailing-slash routes cover the shapes axum's nest leaves
/// unrouted, so every `/v1/o/…` and `/v1/documents/…` shape answers the
/// uniform response (R2-A3).
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route(
            "/v1/authorize",
            post(authorize).layer(DefaultBodyLimit::max(AUTHORIZE_BODY_LIMIT)),
        )
        .route("/v1/internal/admin/apps", internal_post(register_app))
        // §6 admin & ops: the GC sweep trigger (§3.2 refcounted GC, §9 Q6).
        // Same gate family as registration: admin token + private interface
        // (§5.8), enforced inside the handler — `internal_post` carries the
        // R6-A4 wrong-method fallback, so neither internal route answers
        // axum's route-confirming 405 to outsiders.
        .route(
            "/v1/internal/admin/gc",
            internal_post(documents::gc::trigger_sweep),
        )
        .nest("/v1/documents", documents::router())
        .route("/v1/documents/", any(crate::error::uniform_404))
        .nest("/v1/o", byte_endpoints::router())
        .route("/v1/o/", any(byte_endpoints::gated_fallback))
        .with_state(Arc::new(state))
}

/// Header-read timeout for HTTP/1 connections (R5-A1): a client that
/// trickles request headers (slowloris) must not pin a connection task
/// indefinitely. hyper ≥ 1.7 already defaults `header_read_timeout` to
/// 30 s — pinning it here states that guarantee explicitly, so a future
/// default drift upstream cannot silently unbound the header phase.
/// Request-BODY throughput is deliberately untimed (large slow uploads
/// are legitimate traffic); body memory is bounded by the upload slice's
/// whole-stream constraint and the streaming cap.
const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Binds the loopback listener and serves until `shutdown` resolves. The
/// per-connection loop mirrors axum's own serve internals (hyper-util auto
/// builder) with one addition axum::serve does not expose: the §5.7
/// per-IP gate's peer address rides on every request (ConnectInfo), and
/// HTTP/1 connections carry a pinned header-read timeout (R5-A1).
pub async fn serve(
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder as HyperBuilder;
    use hyper_util::service::TowerToHyperService;

    let addr = state.config.listen_addr;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, node = %state.config.node_id, "dokumenq listening");

    let router = router(state);
    let (close_tx, mut close_rx) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        shutdown.await;
        // Dropping the sender closes every receiver: each connection task
        // starts its graceful shutdown.
        drop(close_tx);
    });

    loop {
        tokio::select! {
            // Nothing ever sends on this channel: `changed` resolves only
            // when the sender drops (the shutdown signal), Err(Closed).
            close_result = close_rx.changed() => {
                let _ = close_result;
                break;
            }
            accepted = listener.accept() => {
                let (io, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "listener accept failed");
                        continue;
                    }
                };
                let mut close_rx = close_rx.clone();
                let router = router.clone();
                tokio::spawn(async move {
                    // ConnectInfo is per CONNECTION: every request on this
                    // socket carries the same peer address (the §5.7 gates
                    // and audit rows read it).
                    let service = tower::ServiceBuilder::new()
                        .map_request(move |mut req: hyper::Request<hyper::body::Incoming>| {
                            req.extensions_mut().insert(ConnectInfo(remote_addr));
                            req.map(axum::body::Body::new)
                        })
                        .service(router);
                    let mut builder = HyperBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_READ_TIMEOUT);
                    let conn = builder.serve_connection_with_upgrades(
                        TokioIo::new(io),
                        TowerToHyperService::new(service),
                    );
                    tokio::pin!(conn);
                    tokio::select! {
                        result = &mut conn => {
                            if let Err(e) = result {
                                tracing::trace!(error = %e, "connection ended with error");
                            }
                        }
                        _ = async {
                            let _ = close_rx.changed().await;
                        } => conn.as_mut().graceful_shutdown(),
                    }
                });
            }
        }
    }
    Ok(())
}

async fn healthz(State(state): State<Arc<AppState>>) -> Response {
    let manifest_ok = state.store.readiness().await.is_ok();
    let data_root_ok = state.config.data_root_reachable();
    let ok = manifest_ok && data_root_ok;
    let body = json!({
        "status": if ok { "ok" } else { "degraded" },
        "node": state.config.node_id,
        "checks": { "manifest": manifest_ok, "data_root": data_root_ok },
    });
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(body),
    )
        .into_response()
}

/// §6/§5.8: internal endpoints are gated by an admin token *and* the
/// private interface. The token check lives in the handler; this is the
/// in-process half of the private-interface gate — never trust the default
/// listen address alone (a single env change would otherwise expose the
/// route). Behind nginx the direct peer is always loopback, so the check is
/// free in the deployed topology. Shared by every internal handler
/// (registration, GC trigger).
pub(crate) fn private_interface(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// The §6 internal/admin POST-route builder (R6-A4 family fix): pairs the
/// handler with the [`wrong_method_fallback`] so a method probe on a routed
/// internal path can never reach axum's bare 405 — the response that would
/// prove the route exists to a peer the gate is designed to blind (§5.8).
/// Every internal route goes through this builder; if a non-POST internal
/// route ever lands (§6's GET list / PATCH quota shapes), give it the same
/// pairing here rather than re-copying the fallback at its route site.
///
/// Built as `any(fallback).post(handler)`, NOT `post(handler).fallback(...)`
/// (D1-A1): axum's MethodRouter stamps the routed methods' `Allow` header
/// onto a custom fallback's response — status-agnostic — so the fallback
/// shape would answer the non-loopback 404 with `allow: POST` and leak route
/// existence (plus the accepted method) in header form. `any()` marks the
/// router to skip that stamping, and the marker survives the chained
/// `.post()`, so fallback responses are never touched; the loopback 405's
/// `Allow: POST` is set by the fallback itself.
pub(crate) fn internal_post<H, T>(handler: H) -> MethodRouter<Arc<AppState>>
where
    H: Handler<T, Arc<AppState>>,
    T: 'static,
{
    any(wrong_method_fallback).post(handler)
}

/// Wrong-method fallback shared by the internal/admin surface (R6-A4): a
/// non-loopback peer asking the wrong method gets the same empty route-miss
/// 404 the POST gate gives it — never axum's route-confirming 405, and with
/// NO `Allow` header, so the probe is indistinguishable from a route miss
/// down to the headers (D1-A1: axum would otherwise stamp the routed
/// methods' `Allow` onto this very response). Loopback keeps the 405 (+
/// `Allow: POST`, RFC 9110 §10.2.2) as the local operator's debugging hint.
/// No audit rows either way: a method probe is not a gated rejection (the
/// POST gate only audits after the private-interface check, and a route
/// miss writes no rows).
async fn wrong_method_fallback(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    if private_interface(&addr) {
        return (StatusCode::METHOD_NOT_ALLOWED, [("allow", "POST")]).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

/// `POST /v1/internal/admin/apps` (§6): issues `app_id` + 256-bit secret
/// once. The response body is the only plaintext secret that ever exists
/// (§2.3); the manifest keeps the SHA-256 hash.
async fn register_app(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // Non-loopback peers get the same empty 404 a missing route would —
    // indistinguishable, per the §2.3 no-existence-leak style — and the
    // token is never even compared (before any audit work, too: a route
    // miss leaves no rows).
    if !private_interface(&addr) {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let ip = addr.ip().to_string();
    if !bearer(&headers).is_some_and(|t| state.admin_token.matches(&t)) {
        audit_best_effort(
            &state,
            None,
            None,
            "admin.reject",
            None,
            Some(ip.as_str()),
            "unauthorized",
        )
        .await;
        return Err(ApiError::Unauthorized("invalid admin token"));
    }

    let app_id = format!("app_{}", ulid::Ulid::new().to_string().to_lowercase());
    let secret = random_secret();
    let secret_hash = util::sha256_hex(secret.as_bytes());
    state
        .store
        .insert_app_credential(&app_id, &secret_hash, util::unix_now())
        .await?;
    audit_best_effort(
        &state,
        Some(&app_id),
        None,
        "admin.app.registered",
        None,
        Some(ip.as_str()),
        "ok",
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({ "app_id": app_id, "secret": secret })),
    )
        .into_response())
}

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
async fn authorize(
    State(state): State<Arc<AppState>>,
    identity: AppIdentity<AuthorizeAction>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let AppIdentity { credential, ip, .. } = identity;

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
                Some(&credential.app_id),
                Some(&minted.subject_tag),
                "authorize.mint",
                Some(&minted.doc_id),
                Some(ip.as_str()),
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
                Some(&credential.app_id),
                None,
                "authorize.reject",
                None,
                Some(ip.as_str()),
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

    let doc_id = match req.method {
        Method::Put => {
            let size = req
                .size
                .ok_or_else(|| ApiError::BadRequest("size is required for put".into()))?;
            if req.mime.as_ref().is_none_or(|m| m.is_empty()) {
                return Err(ApiError::BadRequest("mime is required for put".into()));
            }
            // Per-object cap (§2.3). Aggregate max_bytes/max_objects quota is
            // the premium lever later (#384/#377) and is not enforced yet
            // (unreachable columns, PR #4 A7 — R2-A5).
            if size > upload_cap(&credential.max_upload_bytes, &state.config) {
                return Err(ApiError::PayloadTooLarge("size exceeds the upload cap"));
            }
            // doc_id is a fresh ULID minted at authorize time (§4.1).
            ulid::Ulid::new().to_string()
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
                disposition,
            },
            util::unix_now(),
        )
        // Mint inputs are validated fail-closed (§2.4 canonical string);
        // the client-supplied ones are pre-validated above, so a rejection
        // here is a bad request.
        .map_err(|_| ApiError::BadRequest("request fields are not acceptable".into()))?;
    Ok(minted)
}

/// 256 bits of OS randomness, base64url. The plaintext exists only in the
/// registration response (§2.3).
fn random_secret() -> String {
    use base64::Engine as _;
    use rand::TryRngCore;
    let mut buf = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut buf)
        .expect("OS entropy source failed");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}
