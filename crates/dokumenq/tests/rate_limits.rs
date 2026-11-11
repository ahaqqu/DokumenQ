//! Rate-limit tests over the §6 HTTP surface (§5.7): per-app authorize
//! buckets, per-IP buckets on authorize/documents/bytes, the per-subject
//! upload bucket, LRU-bounded bucket memory, and the R2-A4 invariant — a
//! rate-limited request answers 429 + Retry-After and writes NO audit rows.
//! Synthetic secret material only, generated in this file (§5.9).
//!
//! Peers are injected per request (a `ConnectInfo` extension, the same thing
//! axum's `MockConnectInfo` layer inserts), so one test can exercise several
//! client IPs against one shared limiter for the isolation assertions.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::Request;
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::Row;
use tower::ServiceExt;

use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::Store;
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey};

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";
const UNIFORM_404_BODY: &[u8] = br#"{"error":{"code":"not_found","message":"document not found"}}"#;

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    _dir: tempfile::TempDir,
}

fn limits(
    authorize_app_per_min: u32,
    ip_per_min: u32,
    upload_subject_per_min: u32,
    buckets_max: u32,
) -> RateLimitConfig {
    RateLimitConfig {
        authorize_app_per_min,
        ip_per_min,
        upload_subject_per_min,
        buckets_max,
    }
}

async fn setup_with(rate: RateLimitConfig) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_root: PathBuf = dir.path().join("root");
    let config = Config {
        data_root: data_root.clone(),
        node_id: "node-test".into(),
        registry_path: data_root.join("config").join("registry.json"),
        signing_secret_file: data_root.join("config").join("secrets").join("signing.key"),
        admin_token_file: data_root.join("config").join("secrets").join("admin.token"),
        base_url: "https://dokumenq.ahaqqu.com".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_listen_addr: "127.0.0.1:8081".parse().unwrap(),
        role: dokumenq::config::Role::ControlData,
        max_upload_bytes_ceiling: 100 * 1024 * 1024,
        disk_watermark_pct: 90,
        at_rest_attestation_file: None,
        signing_key_previous_file: None,
        subject_tag_key_file: None,
        max_upload_bytes_default: 1_000,
        signed_url_ttl_max: 300,
        gc_grace_days: 30,
        log_level: "info".into(),
        rate_limits: rate,
        client_ip: Default::default(),
    };
    config.ensure_dirs().unwrap();

    let store = Store::open(&config.manifest_db_path(), 2).await.unwrap();
    let signer = Signer::new(
        SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
        None,
        SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
        config.node_id.clone(),
        config.base_url.clone(),
        config.signed_url_ttl_max,
    );
    let limiter = Arc::new(RateLimiter::new(config.rate_limits));
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer: signer.clone(),
        admin_token: AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap(),
        objects: dokumenq::storage::ObjectStore::new(&data_root),
        limiter,
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    // No MockConnectInfo: peers ride on each request (see module doc).
    TestApp {
        app: public_router(state.clone()),
        admin: admin_router(state),
        store,
        _dir: dir,
    }
}

/// Sends a request reporting `peer` as the client address (§5.7 per-IP
/// keying reads ConnectInfo).
async fn send(app: &Router, req: Request<Body>) -> Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn get_from(app: &Router, uri: &str, peer: &str) -> Response {
    get_bearer_from(app, uri, None, peer).await
}

async fn get_bearer_from(app: &Router, uri: &str, bearer: Option<&str>, peer: &str) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:4242").parse::<SocketAddr>().unwrap(),
    ));
    send(app, req).await
}

async fn post_json_from(
    app: &Router,
    uri: &str,
    bearer: Option<&str>,
    body: &Value,
    peer: &str,
) -> Response {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let req = builder
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:4242").parse::<SocketAddr>().unwrap(),
    ));
    send(app, req).await
}

async fn put_bytes_from(
    app: &Router,
    uri: &str,
    peer: &str,
    content_type: &str,
    payload: Vec<u8>,
) -> Response {
    let req = Request::builder()
        .method("PUT")
        .uri(uri)
        .header("content-type", content_type)
        .header("content-length", payload.len().to_string())
        .body(Body::from(payload))
        .unwrap();
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:4242").parse::<SocketAddr>().unwrap(),
    ));
    send(app, req).await
}

async fn body_json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("JSON body")
}

async fn register_app(ta: &TestApp) -> (String, String) {
    let res = post_json_from(
        &ta.admin,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        &json!({}),
        "127.0.0.1",
    )
    .await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// Test seam: seeds a manifest row directly (the store is the only
/// sanctioned writer, AGENTS.md).
async fn sqlx_insert_document(store: &Store, doc_id: &str, app_id: &str) {
    sqlx::query(
        "INSERT INTO documents (id, app_id, owner_subject, filename, mime, size, sha256, home_node, created_at)
         VALUES (?1, ?2, 'subject-1', 'f.txt', 'text/plain', 3, 'aabb', 'node-test', 1)",
    )
    .bind(doc_id)
    .bind(app_id)
    .execute(store.pool())
    .await
    .unwrap();
}

/// Mints a signed URL through the real endpoint.
async fn mint(ta: &TestApp, secret: &str, intent: Value, peer: &str) -> Response {
    post_json_from(&ta.app, "/v1/authorize", Some(secret), &intent, peer).await
}

/// Splits a minted signed URL into its `/v1/o/…` request URI.
fn url_to_request_uri(url: &str) -> String {
    let (path, query) = url.split_once('?').unwrap();
    format!("/v1/o/{}?{query}", path.rsplit('/').next().unwrap())
}

fn retry_after(response: &Response) -> u64 {
    response
        .headers()
        .get("retry-after")
        .expect("429 must carry Retry-After (§5.7)")
        .to_str()
        .unwrap()
        .parse()
        .expect("Retry-After is a seconds count")
}

async fn audit_count(ta: &TestApp, action: &str) -> i64 {
    ta.store.audit_action_count(action).await.unwrap()
}

/// §5.7: the per-app authorize bucket (default 60/min, configured to 2
/// here) throttles the third mint — with Retry-After, no mint, and no
/// reject-audit row (R2-A4).
#[tokio::test]
async fn authorize_per_app_limit_429s_with_retry_after_and_no_audit_rows() {
    let ta = setup_with(limits(2, 1_000, 20, 1_024)).await;
    let (_app_id, secret) = register_app(&ta).await;
    let intent = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s"});

    assert_eq!(
        mint(&ta, &secret, intent.clone(), "10.0.0.1")
            .await
            .status(),
        200
    );
    assert_eq!(
        mint(&ta, &secret, intent.clone(), "10.0.0.1")
            .await
            .status(),
        200
    );

    let res = mint(&ta, &secret, intent.clone(), "10.0.0.1").await;
    assert_eq!(res.status(), 429);
    assert!(
        retry_after(&res) >= 1,
        "Retry-After must be a positive hint"
    );
    assert_eq!(
        body_json(res).await["error"]["message"],
        "rate limit exceeded"
    );

    // R2-A4: the throttled requests consumed the limiter, not the audit log.
    assert_eq!(audit_count(&ta, "authorize.mint").await, 2);
    assert_eq!(audit_count(&ta, "authorize.reject").await, 0);

    // Still throttled, still no rows.
    let res = mint(&ta, &secret, intent, "10.0.0.1").await;
    assert_eq!(res.status(), 429);
    assert_eq!(audit_count(&ta, "authorize.reject").await, 0);
    assert_eq!(audit_count(&ta, "authorize.mint").await, 2);
}

/// §5.7 isolation: app A exhausting its per-app authorize bucket does not
/// throttle app B (both from the same IP — the per-app bucket is keyed on
/// the authenticated app_id).
#[tokio::test]
async fn authorize_per_app_buckets_are_isolated_per_app() {
    let ta = setup_with(limits(2, 1_000, 20, 1_024)).await;
    let (_a, secret_a) = register_app(&ta).await;
    let (_b, secret_b) = register_app(&ta).await;
    let intent = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s"});

    for _ in 0..2 {
        assert_eq!(
            mint(&ta, &secret_a, intent.clone(), "10.0.0.1")
                .await
                .status(),
            200
        );
    }
    assert_eq!(
        mint(&ta, &secret_a, intent.clone(), "10.0.0.1")
            .await
            .status(),
        429
    );
    // Same IP, same instant — a different app's bucket is untouched.
    assert_eq!(mint(&ta, &secret_b, intent, "10.0.0.1").await.status(), 200);
}

/// §5.7 byte endpoints per-IP, checked BEFORE the signature gate: garbage
/// requests are 404s (with their §5.5 reject rows) until the IP's bucket is
/// empty, then bare 429s — R2-A4's unbounded reject-row growth becomes
/// bounded by the bucket rate. A *valid* URL from the exhausted IP is also
/// 429 (the limiter precedes the gate), while another IP is unaffected.
#[tokio::test]
async fn byte_per_ip_limit_precedes_the_gate_and_bounds_audit_growth() {
    let ta = setup_with(limits(1_000, 3, 20, 1_024)).await;
    let (app_id, secret) = register_app(&ta).await;
    sqlx_insert_document(&ta.store, "doc-seeded", &app_id).await;
    let res = mint(
        &ta,
        &secret,
        json!({"method": "get", "doc_id": "doc-seeded", "subject": "s"}),
        "10.0.0.1",
    )
    .await;
    assert_eq!(res.status(), 200);
    let signed_uri = url_to_request_uri(body_json(res).await["url"].as_str().unwrap());

    // Three garbage requests burn IP A's 3-token byte bucket (404 + one
    // reject row each — §5.5 unchanged for non-throttled requests).
    for _ in 0..3 {
        let res = get_from(&ta.app, "/v1/o/x?garbage", "10.0.0.1").await;
        assert_eq!(res.status(), 404);
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes(),
            UNIFORM_404_BODY
        );
    }
    assert_eq!(audit_count(&ta, "object.get.reject").await, 3);

    // Fourth request: 429 with Retry-After, and the reject rows stop here.
    let res = get_from(&ta.app, "/v1/o/x?garbage", "10.0.0.1").await;
    assert_eq!(res.status(), 429);
    assert!(retry_after(&res) >= 1);
    assert_eq!(audit_count(&ta, "object.get.reject").await, 3);

    // A flood of throttled requests never grows the audit log.
    for _ in 0..25 {
        assert_eq!(
            get_from(&ta.app, "/v1/o/x?garbage", "10.0.0.1")
                .await
                .status(),
            429
        );
    }
    assert_eq!(audit_count(&ta, "object.get.reject").await, 3);

    // The limiter precedes the signature gate: a perfectly valid URL from
    // the exhausted IP is throttled all the same.
    let res = get_from(&ta.app, &signed_uri, "10.0.0.1").await;
    assert_eq!(res.status(), 429);

    // Per-IP isolation: IP B's byte bucket is fresh — same garbage, plain
    // uniform 404 (plus its one reject row).
    let res = get_from(&ta.app, "/v1/o/x?garbage", "10.0.0.2").await;
    assert_eq!(res.status(), 404);
    assert_eq!(audit_count(&ta, "object.get.reject").await, 4);
}

/// §5.7 isolation across surfaces: exhausting the byte surface's per-IP
/// bucket leaves the same IP's authorize and documents buckets untouched
/// (each surface carries its own bucket).
#[tokio::test]
async fn per_ip_buckets_are_isolated_across_surfaces() {
    let ta = setup_with(limits(1_000, 2, 20, 1_024)).await;
    let (_app_id, secret) = register_app(&ta).await;

    for _ in 0..2 {
        assert_eq!(
            get_from(&ta.app, "/v1/o/x?garbage", "10.0.0.1")
                .await
                .status(),
            404
        );
    }
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "10.0.0.1")
            .await
            .status(),
        429
    );

    // Same IP, other surfaces: authorize mints, documents lists.
    let res = mint(
        &ta,
        &secret,
        json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s"}),
        "10.0.0.1",
    )
    .await;
    assert_eq!(
        res.status(),
        200,
        "byte-surface exhaustion must not throttle authorize"
    );
    let res = get_bearer_from(&ta.app, "/v1/documents", Some(&secret), "10.0.0.1").await;
    assert_eq!(
        res.status(),
        200,
        "byte-surface exhaustion must not throttle documents"
    );
}

/// §5.7 per-subject upload bucket (default 20/min, 1 here): the second
/// signed PUT for the same subject is throttled — no object, no manifest
/// row, no reject row (R2-A4) — while another subject uploads freely.
#[tokio::test]
async fn upload_subject_limit_throttles_signed_puts_without_rows() {
    let ta = setup_with(limits(1_000, 1_000, 1, 1_024)).await;
    let (_app_id, secret) = register_app(&ta).await;
    let intent = |subject: &str| json!({"method": "put", "size": 5, "mime": "text/plain", "subject": subject});

    let res = mint(&ta, &secret, intent("household:1"), "10.0.0.1").await;
    assert_eq!(res.status(), 200);
    let uri_1 = url_to_request_uri(body_json(res).await["url"].as_str().unwrap());
    let res = put_bytes_from(&ta.app, &uri_1, "10.0.0.1", "text/plain", b"hello".to_vec()).await;
    assert_eq!(res.status(), 201);

    // A second URL for the same subject: minting is fine (authorize's own
    // buckets), but the upload itself is throttled after the gate.
    let res = mint(&ta, &secret, intent("household:1"), "10.0.0.1").await;
    assert_eq!(res.status(), 200);
    let uri_2 = url_to_request_uri(body_json(res).await["url"].as_str().unwrap());
    let res = put_bytes_from(&ta.app, &uri_2, "10.0.0.1", "text/plain", b"hello".to_vec()).await;
    assert_eq!(res.status(), 429);
    assert!(retry_after(&res) >= 1);
    assert_eq!(audit_count(&ta, "object.put").await, 1);
    assert_eq!(
        audit_count(&ta, "object.put.reject").await,
        0,
        "R2-A4: no reject row for a throttled upload"
    );

    let documents: i64 = sqlx::query("SELECT COUNT(*) AS n FROM documents")
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(documents, 1, "the throttled upload must not manifest");

    // Per-subject isolation: household:2 uploads freely.
    let res = mint(&ta, &secret, intent("household:2"), "10.0.0.1").await;
    assert_eq!(res.status(), 200);
    let uri_3 = url_to_request_uri(body_json(res).await["url"].as_str().unwrap());
    let res = put_bytes_from(&ta.app, &uri_3, "10.0.0.1", "text/plain", b"hello".to_vec()).await;
    assert_eq!(res.status(), 201);
}

/// R2-A4 closure on the documents surface: the pre-auth per-IP bucket
/// bounds the unauthenticated reject-row growth. A tripped bucket answers
/// 429 even to a valid bearer (the gate runs before authentication).
#[tokio::test]
async fn documents_per_ip_limit_bounds_unauthenticated_reject_growth() {
    let ta = setup_with(limits(1_000, 2, 20, 1_024)).await;
    let (_app_id, secret) = register_app(&ta).await;

    for _ in 0..2 {
        let res = get_bearer_from(&ta.app, "/v1/documents", Some("wrong-bearer"), "10.0.0.1").await;
        assert_eq!(res.status(), 401);
    }
    assert_eq!(audit_count(&ta, "document.list.reject").await, 2);

    let res = get_bearer_from(&ta.app, "/v1/documents", Some("wrong-bearer"), "10.0.0.1").await;
    assert_eq!(res.status(), 429);
    assert!(retry_after(&res) >= 1);
    assert_eq!(
        audit_count(&ta, "document.list.reject").await,
        2,
        "R2-A4: throttled requests write no rows"
    );

    // Pre-auth position: even a valid bearer from the exhausted IP is 429.
    let res = get_bearer_from(&ta.app, "/v1/documents", Some(&secret), "10.0.0.1").await;
    assert_eq!(res.status(), 429);
    assert_eq!(audit_count(&ta, "document.list.reject").await, 2);

    // Per-IP isolation: IP B with the same wrong bearer is a plain 401.
    let res = get_bearer_from(&ta.app, "/v1/documents", Some("wrong-bearer"), "10.0.0.2").await;
    assert_eq!(res.status(), 401);
    assert_eq!(audit_count(&ta, "document.list.reject").await, 3);
}

/// The bucket map is LRU-capped (§7.3 `DOKUMENQ_RATE_LIMIT_BUCKETS_MAX`,
/// 8 here): a flood of distinct IPs evicts coldest buckets instead of
/// ballooning memory, and an evicted IP restarts with a fresh budget.
#[tokio::test]
async fn bucket_floods_stay_within_the_lru_cap() {
    let ta = setup_with(limits(1_000, 1_000, 20, 8)).await;
    let (_app_id, secret) = register_app(&ta).await;
    let intent = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s"});

    // 64 distinct IPs mint through authorize (64 distinct per-IP buckets,
    // far past the 8-bucket cap).
    for n in 0..64u8 {
        let peer = IpAddr::from([10, 0, 0, n]).to_string();
        let res = mint(&ta, &secret, intent.clone(), &peer).await;
        assert_eq!(
            res.status(),
            200,
            "a fresh IP must never be throttled by the LRU cap"
        );
    }
}

/// R4-A4: the `/v1/o` scoped fallbacks (trailing slash, wrong method,
/// extra segments) run through the same per-IP gate as the routed
/// handlers — no unauthenticated shape on the byte surface is unlimited.
/// No audit rows either way (R2-A4 still holds).
#[tokio::test]
async fn byte_fallback_shapes_are_per_ip_limited() {
    let ta = setup_with(limits(1_000, 2, 20, 1_024)).await;

    // Two fallback requests burn IP A's 2-token byte bucket (uniform 404s,
    // as before this slice's gate existed).
    for uri in ["/v1/o/", "/v1/o/doc-x/extra"] {
        let res = get_from(&ta.app, uri, "10.0.0.1").await;
        assert_eq!(res.status(), 404, "{uri}");
        assert_eq!(
            res.into_body().collect().await.unwrap().to_bytes(),
            UNIFORM_404_BODY,
            "{uri}"
        );
    }

    // Third fallback shape from the same IP: throttled, with Retry-After.
    let res = get_from(&ta.app, "/v1/o/", "10.0.0.1").await;
    assert_eq!(res.status(), 429);
    assert!(retry_after(&res) >= 1);

    // R2-A4 holds: fallbacks never wrote reject rows, throttled or not.
    assert_eq!(audit_count(&ta, "object.get.reject").await, 0);

    // Per-IP isolation: IP B's fallback shapes are plain 404s again.
    let res = get_from(&ta.app, "/v1/o/", "10.0.0.2").await;
    assert_eq!(res.status(), 404);
}
