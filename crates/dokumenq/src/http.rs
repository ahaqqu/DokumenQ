//! Thin HTTP layer (DESIGN.md §6, §9 Q1): axum handlers that delegate to the
//! signer, the manifest store, the object store, and the config — no
//! business logic lives here. This module owns the two §2.5.2 listeners' routers:
//!
//! - the **public** router ([`public_router`]): `/v1/authorize`,
//!   `/v1/documents*`, `/v1/o/*`, `/v1/healthz`, `/v1/readyz`. Admin paths
//!   are a uniform 404 here — the admin surface lives on its own listener
//!   entirely (§2.5.2).
//! - the **admin** router ([`admin_router`]): `/v1/internal/admin/*`, served
//!   on a loopback listener that is **never proxied** — the bind is the
//!   boundary, the admin token stays required (defense in depth).
//!
//! The signed-URL byte subdomain lives in [`crate::byte_endpoints`] (R2-B2).
//!
//! Every listener wraps its routes in the §6 request-id middleware: a ULID
//! `request_id` is minted per request, echoed as `X-Request-Id`, logged with
//! the (query-free) path, and copied into every audit row the request
//! produces (§5.5).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State};
use axum::handler::Handler;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;

use crate::app_auth::{AppAction, AppIdentity, bearer};
use crate::audit::{audit, audit_best_effort};
use crate::byte_endpoints;
use crate::canonical::{normalize_subject_field, valid_canonical_field};
use crate::config::{AdminToken, Config};
use crate::cors;
use crate::documents;
use crate::error::{ApiError, uniform_404};
use crate::manifest::{AppCredential, DataClass, NewAppCredential, Store};
use crate::rate_limit::{RateLimiter, Surface};
use crate::signing::{Disposition, Method, MintRequest, SignedUrl, Signer};
use crate::upload::upload_cap;
use crate::util;

/// `/v1/authorize` bodies are small JSON intents; a bound keeps oversized
/// request bodies from being buffered (§5.3 spirit). The byte endpoints use
/// their own streaming cap instead of this limit.
const AUTHORIZE_BODY_LIMIT: usize = 64 * 1024;

/// §5.5/§6 response header carrying the request correlation id.
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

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
    /// §7.5 operational counters (atomic; gauges are scrape-time).
    pub metrics: Arc<crate::metrics::Metrics>,
    /// §7.3 disk watermark monitor (uploads 503, readiness flips, /metrics
    /// gauges).
    pub disk: crate::metrics::DiskMonitor,
}

/// The §6 public router: app-token endpoints, the signed-URL byte path, and
/// the health/readiness probes. Admin paths answer the uniform 404 (§2.5.2)
/// — they exist only on the admin listener.
pub fn public_router(state: AppState) -> Router {
    let state = Arc::new(state);
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/readyz", get(readyz))
        .route(
            "/v1/authorize",
            post(authorize).layer(DefaultBodyLimit::max(AUTHORIZE_BODY_LIMIT)),
        )
        .nest("/v1/documents", documents::router())
        .route("/v1/documents/", any(crate::error::uniform_404))
        .nest("/v1/o", byte_endpoints::router())
        .route("/v1/o/", any(byte_endpoints::gated_fallback))
        // §2.5.2: admin paths on the public listener are a uniform 404 —
        // indistinguishable from any other unknown path.
        .fallback(uniform_404)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_id_middleware,
        ))
        .with_state(state)
}

/// The §2.5.2 admin router: internal/admin endpoints only, served on a
/// loopback listener that is never proxied. Handlers still assert the
/// private interface and require the admin token — the bind is the
/// boundary, the token is defense in depth (§5.8).
pub fn admin_router(state: AppState) -> Router {
    let state = Arc::new(state);
    Router::new()
        .route(
            "/v1/internal/admin/apps",
            internal_methods(register_app, list_apps),
        )
        .route(
            "/v1/internal/admin/apps/{app_id}/revoke",
            internal_post(revoke_app),
        )
        // §6 admin & ops: the GC sweep trigger (§3.2 refcounted GC, §9 Q6).
        // Same gate family as registration: admin token + private interface
        // (§5.8), enforced inside the handler — `internal_post` carries the
        // R6-A4 wrong-method fallback, so neither internal route answers
        // axum's route-confirming 405 to outsiders.
        .route(
            "/v1/internal/admin/gc",
            internal_post(documents::gc::trigger_sweep),
        )
        // §6/§7.5: the Prometheus scrape — admin listener ONLY, never
        // proxied (§2.5.2), admin token required. The gauges are computed at
        // scrape time; the counters live in [`crate::metrics::Metrics`].
        .route("/metrics", internal_get(metrics_handler))
        .fallback(uniform_404)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_id_middleware,
        ))
        .with_state(state)
}

/// The §6 request-id middleware (§5.5): mints a ULID per request, exposes it
/// to handlers (and from there to audit rows), echoes it as `X-Request-Id`,
/// and writes the structured request log line. The log carries the PATH only
/// — never the query string, which on the byte path is a live capability
/// (§5.11).
pub(crate) async fn request_id_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let request_id = util::new_ulid();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let surface = crate::metrics::MetricSurface::classify(&path);
    state.metrics.request(surface);
    let start = std::time::Instant::now();

    let (mut parts, body) = req.into_parts();
    parts
        .extensions
        .insert(crate::audit::RequestId(request_id.clone()));
    let response = next.run(Request::from_parts(parts, body)).await;

    let status = response.status().as_u16();
    state.metrics.status(response.status());
    state.metrics.observe(
        surface,
        u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
    );
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        request_id = %request_id,
        method = %method,
        path = %path,
        status,
        duration_ms,
        "request"
    );
    let (mut parts, body) = response.into_parts();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        parts.headers.insert(X_REQUEST_ID, value);
    }
    Response::from_parts(parts, body)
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

/// Binds BOTH §2.5.2 listeners and serves until `shutdown` resolves. The
/// per-connection loop mirrors axum's own serve internals (hyper-util auto
/// builder) with one addition axum::serve does not expose: the §5.7
/// per-IP gate's peer address rides on every request (ConnectInfo), and
/// HTTP/1 connections carry a pinned header-read timeout (R5-A1).
pub async fn serve(
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    let public_addr = state.config.listen_addr;
    let admin_addr = state.config.admin_listen_addr;
    let (close_tx, close_rx) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        shutdown.await;
        // Dropping the sender closes every receiver: each connection task
        // starts its graceful shutdown.
        drop(close_tx);
    });

    let public_listener = tokio::net::TcpListener::bind(public_addr).await?;
    let admin_listener = tokio::net::TcpListener::bind(admin_addr).await?;
    tracing::info!(
        node = %state.config.node_id,
        public = %public_addr,
        admin = %admin_addr,
        "dokumenq listening"
    );

    let public_router = public_router(state.clone());
    let admin_router = admin_router(state);

    tokio::try_join!(
        accept_loop(public_listener, public_router, close_rx.clone()),
        accept_loop(admin_listener, admin_router, close_rx),
    )
    .map(|_| ())
}

/// One listener's accept loop: for each connection, spawn a task serving the
/// router until the graceful-shutdown signal closes its receiver. Shared by
/// the public and admin listeners — the per-connection serving shape (the
/// ConnectInfo injection and the pinned header-read timeout) is identical.
async fn accept_loop(
    listener: tokio::net::TcpListener,
    router: Router,
    mut close_rx: tokio::sync::watch::Receiver<()>,
) -> Result<(), std::io::Error> {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder as HyperBuilder;
    use hyper_util::service::TowerToHyperService;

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

/// `GET /v1/readyz` (§6): readiness — manifest writable, data root
/// reachable, and the §7.3 disk watermark below its threshold (a full disk
/// flips readiness; §7.5's "readiness flap" alert keys on this). Unlike
/// [`healthz`], which must never check disk (a full disk must not
/// restart-loop the service), readiness is exactly the place the watermark
/// belongs.
async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    let manifest_ok = state.store.readiness().await.is_ok();
    let data_root_ok = state.config.data_root_reachable();
    let disk_over_watermark = state.disk.exceeded();
    let disk_usage = state.disk.usage();
    let ok = manifest_ok && data_root_ok && !disk_over_watermark;
    let body = json!({
        "status": if ok { "ok" } else { "unready" },
        "node": state.config.node_id,
        "checks": {
            "manifest": manifest_ok,
            "data_root": data_root_ok,
            "disk": !disk_over_watermark,
        },
        "disk": disk_usage.map(|u| json!({
            "used_pct": u.used_pct,
            "free_bytes": u.free_bytes,
            "watermark_pct": state.disk.watermark_pct,
        })),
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

/// `GET /metrics` (§6, §7.5): the Prometheus text exposition — counters from
/// [`crate::metrics::Metrics`], gauges computed at scrape time (disk via the
/// §7.3 monitor, manifest/audit sizes, snapshot age). Admin listener only,
/// admin token required (§2.5.2); scraped over SSH/tailnet or a loopback-only
/// scrape — never through the public vhost (§7.5).
async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
) -> Response {
    if !private_interface(&addr) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !bearer(&headers).is_some_and(|t| state.admin_token.matches(&t)) {
        audit_best_effort(
            &state,
            &ctx.0,
            None,
            None,
            "admin.reject",
            None,
            "unauthorized",
        )
        .await;
        return ApiError::Unauthorized("invalid admin token").into_response();
    }

    let mut body = state.metrics.render_counters();

    // Disk gauges (§7.5): used/headroom bytes + the used-% the §7.3
    // watermark judges. An unobservable disk renders nothing — the absent
    // series is the alert's blind spot, a wrong 0 would not be.
    if let Some(usage) = state.disk.usage() {
        let watermark = state.disk.watermark_pct;
        body.push_str("# HELP dokumenq_disk_bytes Data-root filesystem capacity.\n");
        body.push_str("# TYPE dokumenq_disk_bytes gauge\n");
        body.push_str(&format!(
            "dokumenq_disk_bytes{{kind=\"total\"}} {}\n",
            usage.total_bytes
        ));
        body.push_str(&format!(
            "dokumenq_disk_bytes{{kind=\"free\"}} {}\n",
            usage.free_bytes
        ));
        body.push_str(
            "# HELP dokumenq_disk_used_percent Data-root used percentage (§7.3 watermark input).\n",
        );
        body.push_str("# TYPE dokumenq_disk_used_percent gauge\n");
        body.push_str(&format!(
            "dokumenq_disk_used_percent{{watermark=\"{watermark}\"}} {}\n",
            usage.used_pct,
        ));
    }

    // Manifest + audit sizes (§7.5 "manifest and audit DB sizes"). The WAL
    // sidecar is counted with the db: it is state a restore needs.
    let mut manifest_bytes = file_size(&state.config.manifest_db_path());
    manifest_bytes += file_size(&state.config.manifest_db_path().with_extension("db-wal"));
    body.push_str("# HELP dokumenq_manifest_bytes Manifest database size (db + WAL).\n");
    body.push_str("# TYPE dokumenq_manifest_bytes gauge\n");
    body.push_str(&format!("dokumenq_manifest_bytes {manifest_bytes}\n"));

    // Audit rows: append-only (§5.5) and AUTOINCREMENT, so MAX(id) IS the
    // row count — a full scan on every scrape would not be.
    let audit_rows = sqlx::query("SELECT COALESCE(MAX(id), 0) AS n FROM audit_log")
        .fetch_one(state.store.pool())
        .await
        .ok()
        .and_then(|row| row.try_get::<i64, _>("n").ok())
        .unwrap_or(0);
    body.push_str(
        "# HELP dokumenq_audit_rows Append-only audit rows (§5.5; never purged in v1).\n",
    );
    body.push_str("# TYPE dokumenq_audit_rows gauge\n");
    body.push_str(&format!("dokumenq_audit_rows {audit_rows}\n"));

    // Quota leases in flight (§2.3 A7) — an operator sanity signal for the
    // reserve/settle machinery.
    let reservations = sqlx::query("SELECT COUNT(*) AS n FROM quota_reservations")
        .fetch_one(state.store.pool())
        .await
        .ok()
        .and_then(|row| row.try_get::<i64, _>("n").ok())
        .unwrap_or(0);
    body.push_str("# HELP dokumenq_quota_reservations In-flight quota reservations (§2.3).\n");
    body.push_str("# TYPE dokumenq_quota_reservations gauge\n");
    body.push_str(&format!("dokumenq_quota_reservations {reservations}\n"));

    // Backup age (§7.5): the newest local manifest snapshot's age in
    // seconds; absent series = no snapshot yet (the §7.5 alert on age > 26 h
    // must not fire on an empty directory).
    if let Some(age) =
        crate::backup::snapshot_age_secs(&state.config.snapshots_dir(), util::unix_now())
    {
        body.push_str("# HELP dokumenq_snapshot_age_seconds Age of the newest local manifest snapshot (§5.6).\n");
        body.push_str("# TYPE dokumenq_snapshot_age_seconds gauge\n");
        body.push_str(&format!("dokumenq_snapshot_age_seconds {age}\n"));
    }

    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// Best-effort file size (gauge input; a missing file is 0).
fn file_size(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// §6/§5.8: internal endpoints are gated by an admin token *and* the
/// private interface. The token check lives in the handler; this is the
/// in-process half of the private-interface gate — never trust the default
/// listen address alone (a single env change would otherwise expose the
/// route). The §2.5.2 admin listener is loopback-bound by construction
/// (config fail-fast), so this check is defense in depth behind the bind.
/// Shared by every internal handler (registration, GC trigger).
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

/// The mixed POST+GET internal route (the §6 apps registration/list pair):
/// the same `any(fallback).post(h).get(h)` shape — the `any()` marker
/// suppresses axum's Allow stamping on the fallback, and the fallback names
/// BOTH routed methods (RFC 9110 §10.2.2 lists every accepted one) on
/// loopback, the headerless route-miss 404 elsewhere.
pub(crate) fn internal_methods<HPost, TPost, HGet, TGet>(
    post_handler: HPost,
    get_handler: HGet,
) -> MethodRouter<Arc<AppState>>
where
    HPost: Handler<TPost, Arc<AppState>>,
    TPost: 'static,
    HGet: Handler<TGet, Arc<AppState>>,
    TGet: 'static,
{
    any(wrong_method_fallback_get_post)
        .post(post_handler)
        .get(get_handler)
}

/// Two-method twin of [`wrong_method_fallback`].
async fn wrong_method_fallback_get_post(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    if private_interface(&addr) {
        return (StatusCode::METHOD_NOT_ALLOWED, [("allow", "GET, POST")]).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

/// The GET-only internal route builder (the §6 `/metrics` shape): the same
/// `any(fallback).get(h)` discipline as [`internal_post`] — the `any()`
/// marker suppresses axum's Allow stamping, so a method probe on
/// `/metrics` answers the headerless route-miss 404 off-loopback and the
/// local operator's `405` + `Allow: GET` on loopback.
pub(crate) fn internal_get<H, T>(handler: H) -> MethodRouter<Arc<AppState>>
where
    H: Handler<T, Arc<AppState>>,
    T: 'static,
{
    any(wrong_method_fallback_get).get(handler)
}

/// GET twin of [`wrong_method_fallback`]: `Allow: GET` on loopback, the
/// bare route-miss 404 (no `Allow`, no body) anywhere else.
async fn wrong_method_fallback_get(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    if private_interface(&addr) {
        return (StatusCode::METHOD_NOT_ALLOWED, [("allow", "GET")]).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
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

/// The §6 registration request body (§2.3, §2.6, §5.4): every field is
/// optional with a safe default — no origins (server-side app), `general`
/// data class, no aggregate quotas, the config-default upload cap.
#[derive(Debug, Default, Deserialize)]
pub struct RegisterAppRequest {
    /// §2.6 CORS allowlist for browser transfers (Mode B). Empty = the app
    /// is server-side only (Mode A) and byte endpoints answer no CORS
    /// headers for it.
    pub allowed_origins: Option<Vec<String>>,
    /// §5.4 data class: `general` (default) or `identity` (requires the
    /// vps-written LUKS attestation, §5.4 amendment 1 #4).
    pub data_class: Option<String>,
    /// Aggregate live-bytes quota in bytes (§2.3: logical bytes, not deduped
    /// disk). `None`/`null` = unlimited.
    pub quota_bytes: Option<i64>,
    /// Aggregate live-object-count quota. `None`/`null` = unlimited.
    pub quota_objects: Option<i64>,
    /// Per-object upload cap override (§2.3: the override wins over the
    /// config default, clamped to the config ceiling).
    pub max_upload_bytes: Option<i64>,
}

/// The admin-token gate shared by the §6 internal/admin handlers (§5.8):
/// the private-interface check runs FIRST (empty route-miss 404
/// off-loopback, token never compared, no rows), then the constant-time
/// token check (a failure writes the audited reject row and answers the
/// typed 401). The `Err` side IS the response to return.
async fn admin_gate(
    state: &AppState,
    addr: &SocketAddr,
    ctx: &crate::audit::RequestCtx,
    headers: &HeaderMap,
) -> Result<(), Box<Response>> {
    if !private_interface(addr) {
        return Err(Box::new(StatusCode::NOT_FOUND.into_response()));
    }
    if !bearer(headers).is_some_and(|t| state.admin_token.matches(&t)) {
        audit_best_effort(state, ctx, None, None, "admin.reject", None, "unauthorized").await;
        return Err(Box::new(
            ApiError::Unauthorized("invalid admin token").into_response(),
        ));
    }
    Ok(())
}

/// `POST /v1/internal/admin/apps` (§6): issues `app_id` + 256-bit secret
/// once, together with the §2.3/§2.6/§5.4 policy (`allowed_origins`,
/// `data_class`, quotas). The response body is the only plaintext secret
/// that ever exists (§2.3); the manifest keeps the SHA-256 hash. An empty
/// body means "all defaults" — the credential-plus-policy shape a
/// server-side app needs is one POST away.
async fn register_app(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    // Non-loopback peers get the same empty 404 a missing route would —
    // indistinguishable, per the §2.3 no-existence-leak style — and the
    // token is never even compared (before any audit work, too: a route
    // miss leaves no rows).
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let req: RegisterAppRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        RegisterAppRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid request body: {e}")))?
    };

    // §2.6: origin strings are validated here so the byte path can echo a
    // matched origin verbatim without re-parsing attacker input.
    let origins: Vec<String> = match &req.allowed_origins {
        None => Vec::new(),
        Some(list) => {
            let mut seen: Vec<String> = Vec::with_capacity(list.len());
            for origin in list {
                let normalized = cors::validate_origin(origin)
                    .map_err(|e| ApiError::BadRequest(format!("allowed_origins: {e}")))?;
                let normalized = normalized.as_str().to_string();
                if !seen.contains(&normalized) {
                    seen.push(normalized);
                }
            }
            seen
        }
    };
    let allowed_origins_json =
        serde_json::to_string(&origins).expect("a JSON array of strings serializes");

    // §5.4 (amendment 1 #4): identity-class data is a provisioning gate —
    // no LUKS attestation on this host, no identity registration. Fail
    // closed BEFORE the credential row exists: an identity app must never
    // come to life unattested.
    let data_class = match req.data_class.as_deref() {
        None | Some("general") => DataClass::General,
        Some("identity") => {
            if !state.config.at_rest_attested() {
                audit_best_effort(
                    &state,
                    &ctx,
                    None,
                    None,
                    "admin.app.reject",
                    None,
                    "at_rest_unattested",
                )
                .await;
                return Err(ApiError::Unavailable(
                    "data_class=identity requires the §5.4 at-rest attestation on this host",
                ));
            }
            DataClass::Identity
        }
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "data_class must be general or identity, got {other:?}"
            )));
        }
    };

    // §2.3 quotas: positive, and the per-object override clamped to the
    // §7.3 ceiling. Zero would silently mean "unlimited" under a
    // `IS NOT NULL` read; the registration rejects it instead.
    for (name, value) in [
        ("quota_bytes", req.quota_bytes),
        ("quota_objects", req.quota_objects),
        ("max_upload_bytes", req.max_upload_bytes),
    ] {
        if value.is_some_and(|v| v <= 0) {
            return Err(ApiError::BadRequest(format!("{name} must be > 0")));
        }
    }
    if let Some(max) = req.max_upload_bytes
        && max > i64::try_from(state.config.max_upload_bytes_ceiling).unwrap_or(i64::MAX)
    {
        return Err(ApiError::BadRequest(
            "max_upload_bytes exceeds the configured ceiling".into(),
        ));
    }

    let app_id = format!("app_{}", util::new_ulid());
    let secret = random_secret();
    let secret_hash = util::sha256_hex(secret.as_bytes());
    state
        .store
        .insert_app_credential(NewAppCredential {
            app_id: &app_id,
            secret_hash: &secret_hash,
            allowed_origins_json: &allowed_origins_json,
            data_class,
            quota_bytes: req.quota_bytes,
            quota_objects: req.quota_objects,
            max_upload_bytes: req.max_upload_bytes,
            created_at: util::unix_now(),
        })
        .await?;
    audit_best_effort(
        &state,
        &ctx,
        Some(&app_id),
        None,
        "admin.app.registered",
        None,
        "ok",
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "app_id": app_id,
            "secret": secret,
            "allowed_origins": origins,
            "data_class": data_class.as_str(),
            "quota_bytes": req.quota_bytes,
            "quota_objects": req.quota_objects,
            "max_upload_bytes": req.max_upload_bytes,
        })),
    )
        .into_response())
}

/// `GET /v1/internal/admin/apps` (§6): the §2.3/§2.6/§5.4 policy and state
/// of every registered app — never secret material (hashes stay in the
/// manifest module).
async fn list_apps(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let apps: Vec<serde_json::Value> = state
        .store
        .list_apps()
        .await?
        .into_iter()
        .map(|app| {
            let origins: Vec<String> =
                serde_json::from_str(&app.allowed_origins).unwrap_or_default();
            json!({
                "app_id": app.app_id,
                "allowed_origins": origins,
                "data_class": app.data_class,
                "quota_bytes": app.quota_bytes,
                "quota_objects": app.quota_objects,
                "max_upload_bytes": app.max_upload_bytes,
                "created_at": app.created_at,
                "revoked_at": app.revoked_at,
            })
        })
        .collect();
    Ok((StatusCode::OK, Json(json!({ "apps": apps }))).into_response())
}

/// `POST /v1/internal/admin/apps/{id}/revoke` (§6): sets `revoked_at` —
/// the app token stops authenticating immediately, outstanding signed URLs
/// die within one TTL (§2.3). Audited; an unknown app is a typed 404.
async fn revoke_app(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
    Path(app_id): Path<String>,
) -> Result<Response, ApiError> {
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let revoked = state.store.revoke_app(&app_id, util::unix_now()).await?;
    if !revoked {
        audit_best_effort(
            &state,
            &ctx,
            Some(&app_id),
            None,
            "admin.app.reject",
            None,
            "not_found",
        )
        .await;
        return Err(ApiError::NotFound("app not found"));
    }
    audit_best_effort(
        &state,
        &ctx,
        Some(&app_id),
        None,
        "admin.app.revoked",
        None,
        "ok",
    )
    .await;
    Ok((
        StatusCode::OK,
        Json(json!({ "app_id": app_id, "revoked_at": util::unix_now() })),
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
            // doc_id is a fresh ULID minted at authorize time (§4.1).
            util::new_ulid()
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
