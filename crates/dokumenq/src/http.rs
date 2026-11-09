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

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::handler::Handler;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get, post};
use axum::{Json, Router};
use serde_json::json;

use crate::byte_endpoints;
use crate::config::{AdminToken, Config};
use crate::documents;
use crate::error::uniform_404;
use crate::manifest::Store;
use crate::rate_limit::RateLimiter;
use crate::signing::Signer;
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
            post(crate::authorize::authorize).layer(DefaultBodyLimit::max(AUTHORIZE_BODY_LIMIT)),
        )
        .nest("/v1/documents", documents::router())
        // §5.7 (A6): the trailing-slash shape runs through the SAME per-IP
        // documents gate as the nested routes — no unauthenticated shape on
        // the surface is unlimited (the byte path's R4-A4 rule, mirrored).
        .route("/v1/documents/", any(documents::gated_fallback))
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
            internal_methods(
                crate::admin_endpoints::register_app,
                crate::admin_endpoints::list_apps,
            ),
        )
        .route(
            "/v1/internal/admin/apps/{app_id}/revoke",
            internal_post(crate::admin_endpoints::revoke_app),
        )
        // §6 rotate: mint a new secret, shown once; the old one dies
        // immediately (§2.3 "rotation = issue new credential, revoke old";
        // the disclosed delta from the §5.12 prev-hash sketch is in API.md).
        .route(
            "/v1/internal/admin/apps/{app_id}/rotate",
            internal_post(crate::admin_endpoints::rotate_app_secret),
        )
        // §6 PATCH: the policy surface (quotas / origins / data class) —
        // registration's validators, one copy (§6: no drift).
        .route(
            "/v1/internal/admin/apps/{app_id}",
            internal_patch(crate::admin_endpoints::patch_app),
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
        .route(
            "/metrics",
            internal_get(crate::admin_endpoints::metrics_handler),
        )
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

/// The PATCH-only internal route builder (the §6 policy-PATCH shape): the
/// same `any(fallback)` discipline as [`internal_post`] — a method probe on
/// the PATCH route answers the headerless route-miss 404 off-loopback and
/// the local operator's `405` + `Allow: PATCH` on loopback.
pub(crate) fn internal_patch<H, T>(handler: H) -> MethodRouter<Arc<AppState>>
where
    H: Handler<T, Arc<AppState>>,
    T: 'static,
{
    any(wrong_method_fallback_patch).patch(handler)
}

/// PATCH twin of [`wrong_method_fallback`]: `Allow: PATCH` on loopback, the
/// bare route-miss 404 (no `Allow`, no body) anywhere else.
async fn wrong_method_fallback_patch(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Response {
    if private_interface(&addr) {
        return (StatusCode::METHOD_NOT_ALLOWED, [("allow", "PATCH")]).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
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
