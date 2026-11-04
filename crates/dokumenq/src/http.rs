//! Thin HTTP layer (DESIGN.md §6, §9 Q1): axum handlers that delegate to the
//! signer, the manifest store, the object store, and the config — no
//! business logic lives here.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::json;

use crate::config::{AdminToken, Config};
use crate::error::ApiError;
use crate::manifest::{AppCredential, AuditEntry, NewDocument, Store, StoreError};
use crate::signing::{Disposition, Method, MintRequest, SignedUrl, Signer, UrlToken, VerifyError};
use crate::sniff::{self, Declared, SniffError};
use crate::storage::{ObjectError, SNIFF_HEAD_BYTES};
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
}

/// Builds the §6 router. Unauthenticated surface: `GET /v1/healthz` plus the
/// signed-URL byte endpoints `/v1/o/{doc_id}` (§6 sanctions these; the
/// listener is loopback-bound and nginx restricts what it forwards, §5.8).
/// The default axum body limit does not apply to the byte path — the size
/// cap there is per-app and enforced by streaming (§5.3, §2.3).
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route(
            "/v1/authorize",
            post(authorize).layer(DefaultBodyLimit::max(AUTHORIZE_BODY_LIMIT)),
        )
        .route("/v1/internal/admin/apps", post(register_app))
        .route(
            "/v1/o/{doc_id}",
            get(get_object)
                .put(put_object)
                .layer(DefaultBodyLimit::disable()),
        )
        // An empty doc_id segment never reaches the {doc_id} handler; route
        // it to the same uniform response so every /v1/o/ request shape
        // answers identically (R-A2 of issue #5, §2.3).
        .route(
            "/v1/o/",
            get(|| async { uniform_not_found() }).put(|| async { uniform_not_found() }),
        )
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
                None,
                "authorize.reject",
                None,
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
    if req.subject.trim().is_empty() {
        return Err(ApiError::BadRequest("subject is required".into()));
    }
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
        && !crate::signing::valid_canonical_field(collection)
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
            // Quota lever (§2.3): per-app cap wins, else the config default.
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
                subject: &req.subject,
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

/// Per-app upload cap (§2.3): the credential override wins when positive,
/// else the config default. Shared by authorize and PUT completion.
fn upload_cap(max_upload_bytes: &Option<i64>, config: &Config) -> u64 {
    max_upload_bytes
        .and_then(|v| u64::try_from(v).ok())
        .filter(|v| *v > 0)
        .unwrap_or(config.max_upload_bytes_default)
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

// ---------------------------------------------------------------------------
// Signed-URL byte endpoints (§6): GET /v1/o/{doc_id} streams bytes, PUT
// /v1/o/{doc_id} receives bytes.
// ---------------------------------------------------------------------------

/// R-A2 (issue #5): every byte-endpoint gate rejection — malformed, tampered,
/// expired, method-mismatched signatures, and unknown/foreign/deleted
/// documents — maps to ONE identical response, so the endpoint is never a
/// doc-existence oracle (§2.3: a foreign app's object is indistinguishable
/// from a missing one; §5.2: fail closed). The distinguishing result labels
/// go to the audit log only (§5.5).
fn uniform_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "document not found" })),
    )
        .into_response()
}

/// Parse-and-verify gate shared by both byte endpoints (§5.2 fail-closed
/// order: malformed → signature → expiry → method). On any failure: an
/// audited best-effort row, then the uniform response. Success returns the
/// verified token; app-scoping against the manifest is the caller's job.
/// The error half is `()` on purpose: every rejection is the SAME response
/// (R-A2), which the caller materializes with [`uniform_not_found`].
async fn byte_gate(
    state: &AppState,
    ip: &str,
    reject_action: &'static str,
    expected: Method,
    doc_id: &str,
    query: Option<&str>,
) -> Result<UrlToken, ()> {
    let token = match UrlToken::parse(doc_id, query.unwrap_or("")) {
        Ok(token) => token,
        Err(_) => {
            byte_reject_audit(state, ip, reject_action, doc_id, None, "malformed").await;
            return Err(());
        }
    };
    if let Err(e) = state.signer.verify(&token, expected, util::unix_now()) {
        let result = match e {
            VerifyError::BadSignature => "bad_signature",
            VerifyError::Expired => "expired",
            VerifyError::MethodMismatch => "method_mismatch",
            VerifyError::Malformed => "malformed",
        };
        byte_reject_audit(state, ip, reject_action, doc_id, Some(&token), result).await;
        return Err(());
    }
    Ok(token)
}

/// Audit row for a byte-endpoint rejection (§5.5). Presented app_id /
/// subject_tag / doc_id are attacker-controlled there, so they pass through
/// [`util::audit_bounded`] — unfit values are simply omitted from the row,
/// the action/node/IP/result always remain.
async fn byte_reject_audit(
    state: &AppState,
    ip: &str,
    action: &'static str,
    doc_id: &str,
    token: Option<&UrlToken>,
    result: &'static str,
) {
    audit_best_effort(
        state,
        token
            .map(|t| t.app_id.as_str())
            .and_then(util::audit_bounded),
        token
            .map(|t| t.subject_tag.as_str())
            .and_then(util::audit_bounded),
        action,
        util::audit_bounded(doc_id),
        Some(ip),
        result,
    )
    .await;
}

/// `GET /v1/o/{doc_id}?m=get&e=…&a=…&u=…&d=…&mac=…` (§6): stream bytes.
/// Disposition honored (inline vs attachment); `Cache-Control: private,
/// no-store`; audited.
async fn get_object(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(doc_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let ip = addr.ip().to_string();
    let token = match byte_gate(
        &state,
        &ip,
        "object.get.reject",
        Method::Get,
        &doc_id,
        query.as_deref(),
    )
    .await
    {
        Ok(token) => token,
        Err(_) => return uniform_not_found(),
    };

    // App-scoped, live-only lookup (§5.2, §2.3): missing, foreign, or
    // soft-deleted documents all map to the uniform response.
    let doc = match state.store.find_live_document(&token.app_id, &doc_id).await {
        Ok(Some(doc)) => doc,
        Ok(None) => {
            byte_reject_audit(
                &state,
                &ip,
                "object.get.reject",
                &doc_id,
                Some(&token),
                "not_found",
            )
            .await;
            return uniform_not_found();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // Object presence and size sanity before any bytes or audit rows: a
    // manifest row whose bytes vanished is a corruption signal (§3.1 free
    // integrity checks), not a 404.
    let (file, len) = match state.objects.open(&doc.sha256).await {
        Ok(found) => found,
        Err(ObjectError::Missing) => {
            tracing::error!(doc_id, sha256 = %doc.sha256, "object missing for live document");
            byte_reject_audit(
                &state,
                &ip,
                "object.get.reject",
                &doc_id,
                Some(&token),
                "object_missing",
            )
            .await;
            return ApiError::Internal("object missing".into()).into_response();
        }
        Err(e) => {
            tracing::error!(doc_id, error = %e, "object open failed");
            return ApiError::from(e).into_response();
        }
    };
    if len != doc.size.unsigned_abs() {
        tracing::error!(
            doc_id,
            manifest_size = doc.size,
            disk_size = len,
            "object size mismatch"
        );
        byte_reject_audit(
            &state,
            &ip,
            "object.get.reject",
            &doc_id,
            Some(&token),
            "object_corrupt",
        )
        .await;
        return ApiError::Internal("object corrupt".into()).into_response();
    }

    // §5.5 fail-closed: the audit row must exist before bytes leave the node
    // (the same rule PR #6 A2 pinned for mints).
    if let Err(e) = audit(
        &state,
        Some(&token.app_id),
        Some(&token.subject_tag),
        "object.get",
        Some(&doc_id),
        Some(&ip),
        "ok",
    )
    .await
    {
        tracing::warn!(error = %e, "byte GET audit write failed; failing closed (§5.5)");
        return ApiError::Unavailable("service temporarily unavailable").into_response();
    }

    // Stream from disk — never fully buffered (§2.4). Disposition per the
    // signed `d` parameter (§6), always with a sanitized basename (§5.3).
    let filename = util::sanitize_filename(&doc.filename);
    let disposition = match token.disposition {
        Disposition::Inline => format!("inline; filename=\"{filename}\""),
        Disposition::Attachment => format!("attachment; filename=\"{filename}\""),
    };
    let stream = tokio_util::io::ReaderStream::new(file);
    (
        StatusCode::OK,
        [
            ("content-type", doc.mime.as_str()),
            ("content-length", len.to_string().as_str()),
            ("cache-control", "private, no-store"),
            ("content-disposition", disposition.as_str()),
            ("x-content-type-options", "nosniff"),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

/// `PUT /v1/o/{doc_id}?m=put&e=…&a=…&u=…&mac=…` (§6): receive bytes.
/// Size cap (Content-Length pre-check + while streaming) and magic-byte
/// sniff on completion; manifest row created; audited.
async fn put_object(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(doc_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let ip = addr.ip().to_string();
    let token = match byte_gate(
        &state,
        &ip,
        "object.put.reject",
        Method::Put,
        &doc_id,
        query.as_deref(),
    )
    .await
    {
        Ok(token) => token,
        Err(_) => return uniform_not_found(),
    };

    // Replay guard: doc_ids are fresh ULIDs minted per authorize (§4.1), so
    // a live row for the id means a replayed URL. Post-gate rejection —
    // distinguishable only to the (legitimate) URL holder. The upload is
    // rejected before any body bytes are read.
    match state.store.document_id_taken(&doc_id).await {
        Ok(true) => {
            byte_reject_audit(
                &state,
                &ip,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "conflict",
            )
            .await;
            return ApiError::Conflict("document already exists").into_response();
        }
        Ok(false) => {}
        Err(e) => return ApiError::from(e).into_response(),
    }

    // Quota again at PUT completion (§2.3). The credential row of the
    // verified app provides the per-app override; a vanished row is corrupt
    // state → fail closed.
    let cap = match state.store.find_app_upload_cap(&token.app_id).await {
        Ok(crate::manifest::AppUploadCap::Row(max_upload_bytes)) => {
            upload_cap(&max_upload_bytes, &state.config)
        }
        Ok(crate::manifest::AppUploadCap::Missing) => {
            tracing::error!(app_id = %token.app_id, "credential row missing at PUT completion");
            byte_reject_audit(
                &state,
                &ip,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "app_unknown",
            )
            .await;
            return ApiError::Unavailable("service temporarily unavailable").into_response();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // §5.3: size cap enforced on Content-Length *before* reading the body.
    if let Some(declared) = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        && declared > cap
    {
        byte_reject_audit(
            &state,
            &ip,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "too_large",
        )
        .await;
        return ApiError::PayloadTooLarge("size exceeds the upload cap").into_response();
    }

    // §5.3 allowlist: the declared type must be acceptable before the body
    // is read, and it is what the manifest will record (never overridden by
    // what the bytes look like).
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if content_type.is_empty() {
        byte_reject_audit(
            &state,
            &ip,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "missing_content_type",
        )
        .await;
        return ApiError::BadRequest("content-type is required".into()).into_response();
    }
    let declared = match sniff::classify_declared(content_type) {
        Ok(declared) => declared,
        Err(SniffError::Unsupported) => {
            byte_reject_audit(
                &state,
                &ip,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "unsupported_media_type",
            )
            .await;
            return ApiError::UnsupportedMediaType("unsupported media type").into_response();
        }
        Err(SniffError::Mismatch) => unreachable!("classify never returns Mismatch"),
    };

    // Stream the body into the object store: cap enforced per chunk while
    // streaming (§5.3), sha256 computed on the way, no full buffering (§2.4).
    let mut body = request.into_body();
    let mut writer = match state.objects.writer(cap).await {
        Ok(writer) => writer,
        Err(e) => {
            tracing::error!(error = %e, "object writer creation failed");
            return ApiError::from(e).into_response();
        }
    };
    let mut head: Vec<u8> = Vec::new();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                let Some(data) = frame.data_ref() else {
                    continue;
                };
                if head.len() < SNIFF_HEAD_BYTES {
                    let take = (SNIFF_HEAD_BYTES - head.len()).min(data.len());
                    head.extend_from_slice(&data[..take]);
                }
                if let Err(e) = writer.write(data).await {
                    return match e {
                        ObjectError::TooLarge => {
                            byte_reject_audit(
                                &state,
                                &ip,
                                "object.put.reject",
                                &doc_id,
                                Some(&token),
                                "too_large",
                            )
                            .await;
                            ApiError::PayloadTooLarge("size exceeds the upload cap").into_response()
                        }
                        other => {
                            tracing::error!(error = %other, "object write failed");
                            ApiError::from(other).into_response()
                        }
                    };
                }
            }
            Some(Err(e)) => {
                tracing::warn!(error = %e, "request body error mid-upload");
                return ApiError::BadRequest("upload body was unreadable".into()).into_response();
            }
            None => break,
        }
    }

    // §5.3: magic-byte sniff vs declared mime — mismatch → reject (415),
    // never override. Checked before publish so nothing is written to the
    // object store for a rejected upload.
    if let Declared::Sniff(kind) = declared
        && !sniff::sniff_matches(kind, &head)
    {
        byte_reject_audit(
            &state,
            &ip,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "content_mismatch",
        )
        .await;
        return ApiError::UnsupportedMediaType("content does not match the declared type")
            .into_response();
    }

    let stored = match writer.finish().await {
        Ok(stored) => stored,
        Err(ObjectError::Empty) => {
            byte_reject_audit(
                &state,
                &ip,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "empty_body",
            )
            .await;
            return ApiError::BadRequest("upload body is empty".into()).into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "object publish failed");
            return ApiError::from(e).into_response();
        }
    };

    // §6 upload descriptor `sha256?`: verify the computed digest against
    // the app-declared one (carried in the signed `s=` parameter).
    if let Some(declared_sha) = &token.sha256
        && stored.sha256 != *declared_sha
    {
        byte_reject_audit(
            &state,
            &ip,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "sha_mismatch",
        )
        .await;
        return ApiError::BadRequest("content does not match the declared digest".into())
            .into_response();
    }

    // §5.3: filenames stripped to sanitized basenames. The browser supplies
    // the name via Content-Disposition; RFC 5987 filename* is not parsed.
    let filename = headers
        .get(axum::http::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(content_disposition_filename)
        .map(|raw| util::sanitize_filename(&raw))
        .unwrap_or_else(|| util::FALLBACK_FILENAME.to_string());
    let mime = sniff::bare_mime(content_type).to_ascii_lowercase();

    // Manifest row + object_refs + audit row commit atomically (§3.2, §5.5
    // fail-closed): an upload can never be manifested without its audit row.
    let new_doc = NewDocument {
        id: &doc_id,
        app_id: &token.app_id,
        collection: token.collection.as_deref(),
        owner_subject_tag: &token.subject_tag,
        filename: &filename,
        mime: &mime,
        size: i64::try_from(stored.size).unwrap_or(i64::MAX),
        sha256: &stored.sha256,
        home_node: &state.config.node_id,
        created_at: util::unix_now(),
    };
    let audit_entry = AuditEntry {
        node: &state.config.node_id,
        app_id: Some(&token.app_id),
        subject_tag: Some(&token.subject_tag),
        action: "object.put",
        document_id: Some(&doc_id),
        ip: Some(&ip),
        result: "ok",
    };
    if let Err(e) = state.store.record_upload(new_doc, audit_entry).await {
        tracing::error!(error = %e, "upload manifest write failed");
        return ApiError::from(e).into_response();
    }

    (
        StatusCode::CREATED,
        Json(json!({
            "doc_id": doc_id,
            "sha256": stored.sha256,
            "size": stored.size,
            "mime": mime,
        })),
    )
        .into_response()
}

/// Extracts `filename=` from a Content-Disposition header value (quoted or
/// bare). Value only — the disposition intent comes from the signed `d=`.
fn content_disposition_filename(value: &str) -> Option<String> {
    value.split(';').find_map(|part| {
        let part = part.trim();
        let rest = part.strip_prefix("filename=")?;
        Some(rest.trim().trim_matches('"').to_string())
    })
}

/// Appends an audit row (§5.5). Callers that depend on the row — the mint
/// and the byte GET, per §5.5 fail-closed — propagate the error; everything
/// else wraps this in [`audit_best_effort`].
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
