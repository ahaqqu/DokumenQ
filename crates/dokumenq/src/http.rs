//! Thin HTTP layer (DESIGN.md §6, §9 Q1): axum handlers that delegate to the
//! signer, the manifest store, and the config — no business logic lives here.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::config::{AdminToken, Config};
use crate::error::ApiError;
use crate::manifest::{AppCredential, AuditEntry, Store, StoreError};
use crate::signing::{Method, MintRequest, SignedUrl, Signer};
use crate::util;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Store,
    pub signer: Signer,
    pub admin_token: AdminToken,
}

/// Builds the §6 router. Unauthenticated surface: `GET /v1/healthz` only
/// (§6 sanctions this; the listener is loopback-bound and nginx restricts
/// what it forwards, §5.8).
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/authorize", post(authorize))
        .route("/v1/internal/admin/apps", post(register_app))
        .with_state(Arc::new(state))
}

/// Binds the loopback listener and serves until `shutdown` resolves.
pub async fn serve(
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let addr = state.config.listen_addr;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, node = %state.config.node_id, "dokumenq listening");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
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
/// free in the deployed topology.
fn private_interface(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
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
            "admin.reject",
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
        "admin.app.registered",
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

/// `POST /v1/authorize` (§2.4, §6): verify token → validate intent → mint a
/// short-TTL signed URL → audit the mint.
async fn authorize(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();

    let credential = match authenticate_app(&state, &headers).await {
        Ok(c) => c,
        Err(e) => {
            audit_best_effort(
                &state,
                None,
                "authorize.reject",
                Some(ip.as_str()),
                e.rejection_result(),
            )
            .await;
            return Err(e);
        }
    };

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
            Ok(Json(json!({
                "url": minted.url,
                "doc_id": minted.doc_id,
                "expires_at": minted.expires_at,
                "node": minted.node,
            }))
            .into_response())
        }
        Err(e) => {
            audit_best_effort(
                &state,
                Some(&credential.app_id),
                "authorize.reject",
                Some(ip.as_str()),
                e.rejection_result(),
            )
            .await;
            Err(e)
        }
    }
}

/// Accepted authorize intent (§6). `collection`, `sha256`, and
/// `disposition` are part of the contract but only take effect once the
/// byte path and manifest writes exist (next M1 slice).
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
    if req.subject.trim().is_empty() {
        return Err(ApiError::BadRequest("subject is required".into()));
    }

    let doc_id = match req.method {
        Method::Put => {
            let size = req
                .size
                .ok_or_else(|| ApiError::BadRequest("size is required for put".into()))?;
            if req.mime.as_ref().is_none_or(|m| m.is_empty()) {
                return Err(ApiError::BadRequest("mime is required for put".into()));
            }
            // Quota lever (§2.3): per-app cap wins, else the config default.
            let cap = credential
                .max_upload_bytes
                .and_then(|v| u64::try_from(v).ok())
                .filter(|v| *v > 0)
                .unwrap_or(state.config.max_upload_bytes_default);
            if size > cap {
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
                subject: &req.subject,
                ttl_secs: req.ttl,
                jti: None,
            },
            util::unix_now(),
        )
        // Mint inputs are validated fail-closed (§2.4 canonical string);
        // the only client-supplied one is the GET doc_id, so a rejection
        // here is a bad request.
        .map_err(|_| ApiError::BadRequest("doc_id is not acceptable".into()))?;
    Ok(minted)
}

/// Resolves the app credential from the bearer secret (§6: Authorization:
/// Bearer <app secret>). Unknown or revoked → 401 (§2.3).
async fn authenticate_app(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AppCredential, ApiError> {
    let token = bearer(headers).ok_or(ApiError::Unauthorized("missing app token"))?;
    let secret_hash = util::sha256_hex(token.as_bytes());
    state
        .store
        .find_active_app_by_secret_hash(&secret_hash)
        .await?
        .ok_or(ApiError::Unauthorized("invalid app token"))
}

fn bearer(headers: &HeaderMap) -> Option<String> {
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

/// Appends an audit row (§5.5). Callers that depend on the row — the mint,
/// per §5.5 fail-closed — propagate the error; everything else wraps this
/// in [`audit_best_effort`].
async fn audit(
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
    };
    state.store.audit(entry).await
}

/// Best-effort audit write for paths whose outcome is already fixed: a
/// rejection has already failed closed, and app registration has already
/// committed its credential by the time its row is written — a lost row is
/// a warn, never a changed response (§5.5).
async fn audit_best_effort(
    state: &AppState,
    app_id: Option<&str>,
    action: &str,
    ip: Option<&str>,
    result: &str,
) {
    if let Err(e) = audit(state, app_id, None, action, None, ip, result).await {
        tracing::warn!(action, error = %e, "audit write failed");
    }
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
