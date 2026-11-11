//! End-to-end flow tests over the §6 HTTP surface: healthz, admin app
//! registration, authorize (mint) — with audited failures. Synthetic secret
//! material only, generated in this file and never committed values (§5.9).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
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
use dokumenq::signing::{Method, Signer, SigningKey, TTL_MAX_HARD_CAP_SECS, UrlToken};
use dokumenq::storage::ObjectStore;
use dokumenq::util;

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    signer: Signer,
    _dir: tempfile::TempDir,
}

async fn setup() -> TestApp {
    setup_with_peer("127.0.0.1:4242").await
}

/// `peer` is the client address the router reports via ConnectInfo, so tests
/// can exercise the private-interface gate (§5.8) from non-loopback peers.
async fn setup_with_peer(peer: &str) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_root: PathBuf = dir.path().join("root");
    std::fs::create_dir_all(data_root.join("data")).unwrap();
    std::fs::create_dir_all(data_root.join("manifest")).unwrap();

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
        signed_url_ttl_max: TTL_MAX_HARD_CAP_SECS,
        gc_grace_days: 30,
        log_level: "info".into(),
        rate_limits: RateLimitConfig::default(),
        client_ip: Default::default(),
    };
    config.ensure_dirs().unwrap();

    let store = Store::open(&config.manifest_db_path(), 2).await.unwrap();
    // Synthetic 32-byte key for tests only (§5.9).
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
        objects: ObjectStore::new(&data_root),
        limiter,
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    let app =
        public_router(state.clone()).layer(MockConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    let admin = admin_router(state).layer(MockConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    TestApp {
        app,
        admin,
        store,
        signer,
        _dir: dir,
    }
}

async fn post(app: &Router, uri: &str, bearer: Option<&str>, body: &str) -> Response {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(
            builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn get(app: &Router, uri: &str) -> Response {
    get_with_bearer(app, uri, None).await
}

/// Arbitrary-method request (the wrong-method probes need methods the
/// helper set above does not carry).
async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Vec<u8>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn get_with_bearer(app: &Router, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body_json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("JSON body")
}

/// Registers an app through the real endpoint; returns (app_id, secret).
async fn register_app(ta: &TestApp) -> (String, String) {
    let res = post(&ta.admin, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), "").await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn healthz_reports_ok_with_readiness_checks() {
    let ta = setup().await;
    let res = get(&ta.app, "/v1/healthz").await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["node"], "node-test");
    assert_eq!(body["checks"]["manifest"], true);
    assert_eq!(body["checks"]["data_root"], true);
}

#[tokio::test]
async fn admin_registration_requires_the_admin_token() {
    let ta = setup().await;
    for bearer in [None, Some("wrong-token")] {
        let res = post(&ta.admin, "/v1/internal/admin/apps", bearer, "").await;
        assert_eq!(res.status(), 401);
        assert_eq!(
            body_json(res).await["error"]["message"],
            "invalid admin token"
        );
    }
    assert_eq!(
        ta.store.audit_action_count("admin.reject").await.unwrap(),
        2
    );
}

#[tokio::test]
async fn internal_admin_endpoint_is_loopback_only() {
    // §5.8/§6: the private-interface gate is in-process, not just the
    // default listen address. Non-loopback peers get the same empty 404 a
    // missing route would — with or without a valid token.
    let ta = setup_with_peer("203.0.113.9:4242").await;
    for bearer in [None, Some(ADMIN_TOKEN)] {
        let res = post(&ta.admin, "/v1/internal/admin/apps", bearer, "").await;
        assert_eq!(res.status(), 404);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert!(
            bytes.is_empty(),
            "must be indistinguishable from a route miss"
        );
    }
    // The guard runs before the token check: no comparison, no audit rows.
    assert_eq!(
        ta.store.audit_action_count("admin.reject").await.unwrap(),
        0
    );

    // The gate is scoped to /v1/internal/*: the app surface answers
    // normally from a non-loopback peer (401, not 404).
    let res = post(&ta.app, "/v1/authorize", None, "{}").await;
    assert_eq!(res.status(), 401);
}

/// R6-A4 family fix (issue #14): a wrong-method probe on the registration
/// route must not leak route existence to outsiders — a non-loopback probe
/// answers the same empty route-miss 404 the POST gate gives non-loopback
/// peers (never axum's route-confirming 405), while a loopback probe keeps
/// the 405 + Allow hint for the operator debugging locally. No audit rows
/// on either shape (mirrors the GC-route test in tests/admin_gc.rs). GET is
/// a ROUTED method on this path since the §6 list endpoint landed, so the
/// probe shape below uses DELETE (wrong against both routed methods).
///
/// D1-A1/D1-A2: the non-loopback branch pins the response HEADERS too —
/// axum's MethodRouter stamps the routed methods' `Allow` onto custom
/// fallback responses (status-agnostic), so without the any()-shaped
/// builder the 404 would carry `allow: POST` and still confirm the route.
async fn delete_admin(ta: &TestApp, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method("DELETE").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    ta.admin
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn registration_endpoint_rejects_wrong_methods_like_the_rest_of_the_surface() {
    // Loopback: the operator's method hint survives.
    let ta = setup().await;
    let res = delete_admin(&ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN)).await;
    assert_eq!(res.status(), 405, "wrong method on a routed path");
    assert_eq!(
        res.headers()["allow"],
        "GET, POST",
        "405 carries the routed methods (RFC 9110 §10.2.2)"
    );
    assert_eq!(
        ta.store.audit_action_count("admin.reject").await.unwrap(),
        0,
        "a method probe is not a gated rejection"
    );

    // Non-loopback: the route-miss 404, token ignored, no rows, no body, and
    // no Allow header — indistinguishable from a missing route (§2.3
    // no-existence-leak style).
    let ta = setup_with_peer("10.0.0.9:5000").await;
    let res = delete_admin(&ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN)).await;
    assert_eq!(
        res.status(),
        404,
        "wrong method off-loopback is a route miss"
    );
    assert!(
        res.headers().get("allow").is_none(),
        "the probe's 404 must carry no Allow header (D1-A1: axum stamps it onto custom fallbacks otherwise)"
    );
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert!(
        bytes.is_empty(),
        "the probe's 404 matches the POST gate's empty route-miss shape"
    );
    assert_eq!(
        ta.store.audit_action_count("admin.reject").await.unwrap(),
        0,
        "no rows for probes"
    );
}

/// D1-B1 family sweep: every internal route literal must answer a
/// wrong-method probe with the headerless route-miss shape. Enumerating the
/// family here makes the `internal_post` builder's guarantee testable — a
/// new internal route that skips the builder (and this list) re-leaks route
/// existence in header form (D1-A1), so the sweep is updated in the same PR
/// that adds the route.
#[tokio::test]
async fn every_internal_route_hides_the_allow_header_from_wrong_method_probes() {
    const INTERNAL_ROUTES: [&str; 2] = ["/v1/internal/admin/apps", "/v1/internal/admin/gc"];

    let ta = setup_with_peer("10.0.0.9:5000").await;
    for path in INTERNAL_ROUTES {
        let res = get_with_bearer(&ta.admin, path, Some(ADMIN_TOKEN)).await;
        assert_eq!(
            res.status(),
            404,
            "wrong method off-loopback is a route miss on {path}"
        );
        assert!(
            res.headers().get("allow").is_none(),
            "{path} leaked its accepted method to an off-loopback probe"
        );
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert!(
            bytes.is_empty(),
            "{path} probe must match the route-miss body shape"
        );
    }
}

/// The §1.3 route-miss identity, family-wide (R6-A4/D1-A1): wrong-method
/// probes on the PUBLIC documents surface answer the same body as every
/// gated rejection and a route miss — with NO `Allow` header (the
/// MethodRouter fallback would otherwise stamp the routed methods; the
/// `any()` marker suppresses it, matching the internal routes and the
/// byte path).
#[tokio::test]
async fn wrong_method_probes_on_the_documents_surface_stay_headerless_404s() {
    let ta = setup().await;
    for (method, uri, label) in [
        (
            "POST",
            "/v1/documents/doc1",
            "wrong method on the metadata route",
        ),
        (
            "PATCH",
            "/v1/documents",
            "wrong method on the list/upload route",
        ),
        ("GET", "/v1/documents/", "trailing-slash fallback"),
        (
            "POST",
            "/v1/documents/doc1/extra",
            "extra-segments route miss",
        ),
    ] {
        let res = send(&ta.app, method, uri, None, Vec::new()).await;
        assert_eq!(res.status(), 404, "{label}");
        assert!(
            res.headers().get("allow").is_none(),
            "{uri} ({method}) leaked its accepted methods in header form"
        );
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            bytes.as_ref(),
            br#"{"error":{"code":"not_found","message":"document not found"}}"#,
            "{label} must match the uniform body shape"
        );
    }
}

#[tokio::test]
async fn registration_issues_app_id_and_secret_once() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    assert!(app_id.starts_with("app_"));
    // 256-bit secret → 43 base64url chars, no padding.
    assert_eq!(secret.len(), 43);
    assert!(!secret.contains('='));

    // The stored hash matches the issued secret; the plaintext is not stored.
    let hash = util::sha256_hex(secret.as_bytes());
    let found = ta
        .store
        .find_active_app_by_secret_hash(&hash)
        .await
        .unwrap()
        .expect("credential registered");
    assert_eq!(found.app_id, app_id);
    assert_eq!(
        ta.store
            .audit_action_count("admin.app.registered")
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn authorize_requires_a_valid_app_token() {
    let ta = setup().await;
    let req = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "subject-1"});
    for bearer in [None, Some("no-such-secret")] {
        let res = post(&ta.app, "/v1/authorize", bearer, &req.to_string()).await;
        assert_eq!(res.status(), 401);
    }
    assert_eq!(
        ta.store
            .audit_action_count("authorize.reject")
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        ta.store.audit_action_count("authorize.mint").await.unwrap(),
        0
    );
}

#[tokio::test]
async fn authorize_put_mints_a_verifiable_signed_url() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;

    let req = json!({"method": "put", "size": 10, "mime": "text/plain", "subject": "household:1", "ttl": 60});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["node"], "node-test");
    let url = body["url"].as_str().unwrap();
    let doc_id = body["doc_id"].as_str().unwrap();
    let expires_at = body["expires_at"].as_i64().unwrap();
    assert!(url.starts_with("https://dokumenq.ahaqqu.com/v1/o/"));
    assert!(url.contains(doc_id));
    assert_eq!(doc_id, &body["doc_id"]);

    // The minted URL verifies: signature, expiry window, method scope.
    let (path, query) = url.split_once('?').unwrap();
    let url_doc_id = path.rsplit('/').next().unwrap();
    assert_eq!(url_doc_id, doc_id);
    let token = UrlToken::parse(url_doc_id, query).unwrap();
    assert_eq!(token.method, Method::Put);
    assert_eq!(token.app_id, app_id);
    let now = util::unix_now();
    assert!(now < token.expires_at && token.expires_at - now <= 60 + 5);
    ta.signer.verify(&token, Method::Put, now).unwrap();
    assert_eq!(token.expires_at, expires_at);

    // Raw subject never reaches the URL; the tag does.
    assert!(!url.contains("household:1"));
    assert_eq!(token.subject_tag, ta.signer.subject_tag("household:1"));
    assert_eq!(
        ta.store.audit_action_count("authorize.mint").await.unwrap(),
        1
    );
}

#[tokio::test]
async fn mint_audit_rows_carry_the_subject_tag() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let req = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "household:1"});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    assert_eq!(res.status(), 200);

    // §5.5/§2.4: the mint row correlates by subject_tag — never NULL, never
    // the raw subject.
    let row = sqlx::query("SELECT subject_tag FROM audit_log WHERE action = 'authorize.mint'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    let tag: Option<String> = row.get("subject_tag");
    assert_eq!(
        tag.as_deref(),
        Some(ta.signer.subject_tag("household:1").as_str())
    );
    assert_ne!(tag.as_deref(), Some("household:1"));
}

#[tokio::test]
async fn mint_fails_closed_when_the_audit_write_fails() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;

    // Break the audit path behind the service's back (pool test seam).
    sqlx::query("DROP TABLE audit_log")
        .execute(ta.store.pool())
        .await
        .unwrap();

    // §5.5 fail-closed: an unaudited mint must fail the request, never
    // hand out a URL.
    let req = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s"});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    assert_eq!(res.status(), 503);
    let body = body_json(res).await;
    assert!(body["url"].is_null(), "no URL may escape an unaudited mint");
    assert_eq!(body["error"]["message"], "service temporarily unavailable");
}

#[tokio::test]
async fn authorize_ttl_is_clamped_to_the_cap() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let req =
        json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s", "ttl": 100_000});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    let body = body_json(res).await;
    let now = util::unix_now();
    assert!(
        body["expires_at"].as_i64().unwrap() - now <= i64::try_from(TTL_MAX_HARD_CAP_SECS).unwrap()
    );
}

#[tokio::test]
async fn authorize_get_resolves_through_the_manifest() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;

    // Unknown document → 404 (§2.4: locate the object at authorize).
    let req = json!({"method": "get", "doc_id": "01NOPE", "subject": "s"});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    assert_eq!(res.status(), 404);

    // Seed a manifest row through the store, then authorize a GET for it.
    sqlx_insert_document(&ta.store, "doc-seeded", &app_id).await;
    let req = json!({"method": "get", "doc_id": "doc-seeded", "subject": "s"});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let (path, query) = url.split_once('?').unwrap();
    let token = UrlToken::parse(path.rsplit('/').next().unwrap(), query).unwrap();
    ta.signer
        .verify(&token, Method::Get, util::unix_now())
        .unwrap();

    // A foreign app cannot authorize against app_a's document (§2.3).
    let (_other_id, other_secret) = register_app(&ta).await;
    let req = json!({"method": "get", "doc_id": "doc-seeded", "subject": "s"});
    let res = post(
        &ta.app,
        "/v1/authorize",
        Some(&other_secret),
        &req.to_string(),
    )
    .await;
    assert_eq!(
        res.status(),
        404,
        "foreign app's object is indistinguishable from missing"
    );
}

#[tokio::test]
async fn authorize_rejects_single_use_and_malformed_intents() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;

    let req = json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s", "single_use": true});
    let res = post(&ta.app, "/v1/authorize", Some(&secret), &req.to_string()).await;
    assert_eq!(res.status(), 400); // §9 Q7: single-use is off in v1

    // get without doc_id
    let res = post(
        &ta.app,
        "/v1/authorize",
        Some(&secret),
        r#"{"method":"get","subject":"s"}"#,
    )
    .await;
    assert_eq!(res.status(), 400);

    // put without size
    let res = post(
        &ta.app,
        "/v1/authorize",
        Some(&secret),
        r#"{"method":"put","mime":"text/plain","subject":"s"}"#,
    )
    .await;
    assert_eq!(res.status(), 400);

    // put over the default cap (1_000 in the fixture)
    let res = post(
        &ta.app,
        "/v1/authorize",
        Some(&secret),
        r#"{"method":"put","size":1001,"mime":"text/plain","subject":"s"}"#,
    )
    .await;
    assert_eq!(res.status(), 413);

    // not JSON at all
    let res = post(&ta.app, "/v1/authorize", Some(&secret), "not json").await;
    assert_eq!(res.status(), 400);

    assert_eq!(
        ta.store
            .audit_action_count("authorize.reject")
            .await
            .unwrap(),
        5
    );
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

#[tokio::test]
async fn healthz_degrades_when_data_root_vanishes() {
    let ta = setup().await;
    // Remove the data dir behind the service's back.
    let data = ta._dir.path().join("root").join("data");
    std::fs::remove_dir_all(data).unwrap();
    let res = get(&ta.app, "/v1/healthz").await;
    assert_eq!(res.status(), 503);
    let body = body_json(res).await;
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["checks"]["data_root"], false);
}

// ---------------------------------------------------------------------------
// The serve loop (R5-A1): hyper-util connections with ConnectInfo per socket
// and the pinned header-read timeout.
// ---------------------------------------------------------------------------

/// Builds an AppState whose listener binds a specific port (the serve-loop
/// smoke test needs to know the port; `0` is unobservable).
async fn state_with_listen(addr: &str) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let data_root: PathBuf = dir.path().join("root");
    std::fs::create_dir_all(data_root.join("data")).unwrap();
    std::fs::create_dir_all(data_root.join("manifest")).unwrap();

    let config = Config {
        data_root: data_root.clone(),
        node_id: "node-test".into(),
        registry_path: data_root.join("config").join("registry.json"),
        signing_secret_file: data_root.join("config").join("secrets").join("signing.key"),
        admin_token_file: data_root.join("config").join("secrets").join("admin.token"),
        base_url: "https://dokumenq.ahaqqu.com".into(),
        listen_addr: addr.parse().unwrap(),
        admin_listen_addr: "127.0.0.1:8081".parse().unwrap(),
        role: dokumenq::config::Role::ControlData,
        max_upload_bytes_ceiling: 100 * 1024 * 1024,
        disk_watermark_pct: 90,
        at_rest_attestation_file: None,
        signing_key_previous_file: None,
        subject_tag_key_file: None,
        max_upload_bytes_default: 1_000,
        signed_url_ttl_max: TTL_MAX_HARD_CAP_SECS,
        gc_grace_days: 30,
        log_level: "info".into(),
        rate_limits: RateLimitConfig::default(),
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
    let state = AppState {
        config: Arc::new(config.clone()),
        store,
        signer,
        admin_token: AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap(),
        objects: ObjectStore::new(&data_root),
        limiter: Arc::new(RateLimiter::new(RateLimitConfig::default())),
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    (dir, state)
}

/// The serve loop serves real HTTP: healthz answers over a raw socket, the
/// ConnectInfo extension reaches the handlers (the admin gate's loopback
/// check runs — a missing ConnectInfo would fail the extractor, not 401),
/// and shutdown terminates cleanly.
#[tokio::test]
async fn serve_loop_serves_requests_and_shuts_down() {
    // Reserve ports so the test knows where to connect: public + admin
    // (§2.5.2 — two listeners, one process).
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let admin_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_port = admin_probe.local_addr().unwrap().port();
    drop(admin_probe);

    let (_dir, mut state) = state_with_listen(&format!("127.0.0.1:{port}")).await;
    Arc::get_mut(&mut state.config)
        .expect("single owner")
        .admin_listen_addr = format!("127.0.0.1:{admin_port}").parse().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(dokumenq::http::serve(state, async move {
        let _ = shutdown_rx.await;
    }));

    // Connect with retries — serve binds inside its own task.
    let mut stream = loop {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    };

    // healthz: the response body proves the full stack (parse → route →
    // store readiness → serialize → write).
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(b"GET /v1/healthz HTTP/1.1\r\nhost: dokumenq.test\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf);
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "healthz over the serve loop: {response}"
    );
    assert!(response.contains("\"status\":\"ok\""), "{response}");

    // §2.5.2: admin paths on the PUBLIC listener are a uniform 404 — the
    // admin surface exists only on its own listener.
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = concat!(
        "POST /v1/internal/admin/apps HTTP/1.1\r\n",
        "host: dokumenq.test\r\n",
        "authorization: Bearer wrong-token\r\n",
        "content-length: 2\r\n",
        "connection: close\r\n",
        "\r\n",
        "{}",
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf);
    assert!(
        response.starts_with("HTTP/1.1 404 Not Found"),
        "admin path on the public listener is a uniform 404: {response}"
    );
    assert!(response.contains("document not found"), "{response}");

    // ConnectInfo reaches the handler on the ADMIN listener: the admin gate
    // reads the peer from ConnectInfo and answers its token check (401 for a
    // wrong token) — a missing ConnectInfo would fail the extractor with a
    // 500 instead.
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", admin_port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let response = String::from_utf8_lossy(&buf);
    assert!(
        response.starts_with("HTTP/1.1 401 Unauthorized"),
        "the admin gate answered through ConnectInfo: {response}"
    );
    assert!(
        response.contains("x-request-id:"),
        "X-Request-Id echoed: {response}"
    );

    // Shutdown: dropping the sender resolves the serve future.
    drop(shutdown_tx);
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("serve must terminate on shutdown")
        .unwrap();
    assert!(result.is_ok());
}
