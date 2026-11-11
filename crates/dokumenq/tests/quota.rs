//! §2.3 quota tests — reserve-at-mint / settle-at-commit (A7): aggregate
//! `quota_bytes` / `quota_objects` are enforced at `/v1/authorize` (signed
//! PUT intent) and again at PUT completion, concurrent uploads cannot
//! overshoot between check and commit (the reservation is the lease), a
//! failed upload releases its lease, and the GC pass reaps expired ones.
//! Synthetic secret material only, generated in this file (§5.9).

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::Store;
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey};
use dokumenq::storage::ObjectStore;

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    _dir: tempfile::TempDir,
}

async fn setup() -> TestApp {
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
        store: store.clone(),
        signer,
        objects: ObjectStore::new(&data_root),
        admin_token: AdminToken::from_bytes(b"synthetic-admin-token-0123456789abcdef".to_vec())
            .unwrap(),
        limiter: Arc::new(RateLimiter::new(config.rate_limits)),
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    let peer = "127.0.0.1:4242".parse::<std::net::SocketAddr>().unwrap();
    let app = public_router(state.clone()).layer(MockConnectInfo(peer));
    let admin = admin_router(state).layer(MockConnectInfo(peer));
    TestApp {
        app,
        admin,
        store,
        _dir: dir,
    }
}

/// The §2.5.2 listener split: internal/admin paths live on the admin router.
fn router_for(ta: &TestApp, uri: &str) -> Router {
    if uri.starts_with("/v1/internal") {
        ta.admin.clone()
    } else {
        ta.app.clone()
    }
}

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

async fn post_json(ta: &TestApp, uri: &str, bearer: Option<&str>, body: &Value) -> Response {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router_for(ta, uri)
        .oneshot(
            builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn request_bytes(
    ta: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    ta.app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn body_json(response: Response) -> Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    serde_json::from_slice(&bytes).expect("JSON body")
}

/// Registers an app with aggregate quotas through the real endpoint.
async fn register_app(ta: &TestApp, policy: Value) -> (String, String) {
    let res = post_json(ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), &policy).await;
    assert_eq!(res.status(), 201, "registration must succeed: {policy}");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// The signed-PUT URI for a minted URL.
fn byte_uri(url: &str) -> String {
    url.split_once("/v1/o/")
        .map(|(_, rest)| format!("/v1/o/{rest}"))
        .expect("minted URL carries the byte path")
}

async fn authorize_put(ta: &TestApp, secret: &str, intent: Value) -> Response {
    post_json(ta, "/v1/authorize", Some(secret), &intent).await
}

/// The live count of the app's in-flight reservation rows.
async fn reservation_count(ta: &TestApp, app_id: &str) -> i64 {
    let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM quota_reservations WHERE app_id = ?1")
        .bind(app_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    row.0
}

async fn live_bytes(ta: &TestApp, app_id: &str) -> i64 {
    let row: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(size), 0) FROM documents WHERE app_id = ?1 AND deleted_at IS NULL",
    )
    .bind(app_id)
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    row.0
}

#[tokio::test]
async fn authorize_put_over_the_bytes_quota_answers_the_uniform_413() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;

    // 60 fits; 60 again would push live+reserved to 120 > 100 → 413.
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let minted = body_json(res).await;
    let url = minted["url"].as_str().unwrap().to_string();

    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 413, "§2.3/A9: quota is the uniform 413");
    let body = body_json(res).await;
    assert_eq!(body["error"]["message"], "quota exceeded");
    // The 413 carried a reject row (§5.5) — the quota gate is an operation.
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'authorize.reject' AND result = 'too_large'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.0, 1);

    // The FIRST lease is still held while its URL is outstanding.
    assert_eq!(reservation_count(&ta, &_app_id).await, 1);

    // Completing the first upload SETTLES its lease and counts the bytes.
    let payload = vec![7u8; 60];
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "application/octet-stream")],
        payload,
    )
    .await;
    assert_eq!(res.status(), 201);
    assert_eq!(
        reservation_count(&ta, &_app_id).await,
        0,
        "A7: settle at commit"
    );
    assert_eq!(live_bytes(&ta, &_app_id).await, 60);
}

#[tokio::test]
async fn concurrent_reservations_cannot_overshoot_the_quota() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;

    // Two intents of 60 each: the first reserves, the second must fail even
    // though NEITHER has uploaded yet — the lease closes the check-then-
    // commit window (§2.3).
    let first = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(first.status(), 200);
    let second = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(second.status(), 413);
    assert_eq!(reservation_count(&ta, &_app_id).await, 1);
}

#[tokio::test]
async fn a_failed_signed_put_releases_its_lease() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "image/png", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();

    // The upload fails the §5.3 magic-byte sniff (declared png, sent junk).
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "image/png")],
        b"not a png at all".to_vec(),
    )
    .await;
    assert_eq!(res.status(), 415);
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        0,
        "an answered rejection must not hold its TTL lease"
    );

    // Headroom is back: the same size authorizes again.
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn the_objects_quota_counts_live_documents() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta, json!({ "quota_objects": 1 })).await;

    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 10, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "application/octet-stream")],
        b"payload!!!".to_vec(),
    )
    .await;
    assert_eq!(res.status(), 201);

    // The live object fills the 1-object quota.
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 10, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 413);
    let body = body_json(res).await;
    assert_eq!(body["error"]["message"], "quota exceeded");
}

#[tokio::test]
async fn the_commit_time_recheck_rejects_an_upload_that_outgrew_its_lease() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;

    // Reserve 60, but shrink the app's quota under the outstanding URL by
    // rotating the fixture: a second app's rows are untouched, so instead we
    // reduce the quota directly (the PATCH surface is M2; the store is the
    // contract here) — the commit-time re-check must catch the upload even
    // though its lease was minted when 60 still fit.
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    sqlx::query("UPDATE app_credentials SET quota_bytes = 50 WHERE app_id = ?1")
        .bind(&app_id)
        .execute(ta.store.pool())
        .await
        .unwrap();

    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "application/octet-stream")],
        vec![3u8; 60],
    )
    .await;
    assert_eq!(res.status(), 413, "§2.3: enforced AGAIN at PUT completion");
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'object.put.reject' AND result = 'quota_exceeded'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.0, 1);
    assert_eq!(live_bytes(&ta, &app_id).await, 0, "nothing manifested");
}

#[tokio::test]
async fn the_app_token_upload_reserves_the_cap_and_settles_the_real_size() {
    let ta = setup().await;

    // The multipart form declares no size, so the reserve holds the
    // per-object cap — an app pins a cap that fits its quota. Cap 200,
    // quota 400: a 12-byte file reserves 200 and settles to 12 at commit.
    let (app_id, secret) =
        register_app(&ta, json!({ "quota_bytes": 400, "max_upload_bytes": 200 })).await;
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        b"--bq\r\ncontent-disposition: form-data; name=\"subject\"\r\n\r\nhousehold:9\r\n",
    );
    body.extend_from_slice(b"--bq\r\ncontent-disposition: form-data; name=\"file\"; filename=\"j.jpg\"\r\ncontent-type: image/jpeg\r\n\r\n");
    body.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4, 5, 6, 7, 8]);
    body.extend_from_slice(b"\r\n--bq--\r\n");
    let req = Request::builder()
        .method("PUT")
        .uri("/v1/documents")
        .header("authorization", format!("Bearer {secret}"))
        .header("content-type", "multipart/form-data; boundary=bq")
        .body(Body::from(body))
        .unwrap();
    let res = ta.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), 201, "the upload itself succeeds");
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        0,
        "settled at commit"
    );
    assert_eq!(
        live_bytes(&ta, &app_id).await,
        12,
        "the real size, not the cap, counts"
    );

    // A second app whose quota cannot even hold the cap: the upload is
    // refused at the reserve (413) before any byte streams.
    let (tight_app, tight_secret) =
        register_app(&ta, json!({ "quota_bytes": 50, "max_upload_bytes": 200 })).await;
    let body2 = {
        let mut b: Vec<u8> = Vec::new();
        b.extend_from_slice(
            b"--bq\r\ncontent-disposition: form-data; name=\"subject\"\r\n\r\nhousehold:9\r\n",
        );
        b.extend_from_slice(b"--bq\r\ncontent-disposition: form-data; name=\"file\"; filename=\"j.jpg\"\r\ncontent-type: image/jpeg\r\n\r\n");
        b.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4]);
        b.extend_from_slice(b"\r\n--bq--\r\n");
        b
    };
    let req = Request::builder()
        .method("PUT")
        .uri("/v1/documents")
        .header("authorization", format!("Bearer {tight_secret}"))
        .header("content-type", "multipart/form-data; boundary=bq")
        .body(Body::from(body2))
        .unwrap();
    let res = ta.app.clone().oneshot(req).await.unwrap();
    assert_eq!(
        res.status(),
        413,
        "the cap-sized lease does not fit quota 50"
    );
    assert_eq!(reservation_count(&ta, &tight_app).await, 0);
}

#[tokio::test]
async fn expired_leases_release_headroom_and_the_sweep_reaps_them() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;

    // A lease minted "an hour ago" that never settled: seed it directly as
    // the expired-row fixture (state fixtures go through the store, §3.2).
    sqlx::query(
        "INSERT INTO quota_reservations (doc_id, app_id, bytes, created_at, expires_at)
         VALUES ('doc-stale', ?1, 60, 0, -1)",
    )
    .bind(&app_id)
    .execute(ta.store.pool())
    .await
    .unwrap();

    // The stale lease holds headroom only until something reaps it: the
    // next authorize's opportunistic release lets this 60 fit.
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 60, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(
        res.status(),
        200,
        "the expired lease is released at reserve time"
    );
    assert_eq!(reservation_count(&ta, &app_id).await, 1);

    // The GC sweep's lease pass reaps expired rows and reports the count.
    let reaped = ta
        .store
        .reap_expired_reservations(dokumenq::util::unix_now())
        .await
        .unwrap();
    assert_eq!(
        reaped, 0,
        "the reserve already reaped it; the sweep sees none"
    );

    // An unswept expired lease is reaped by the sweep itself.
    sqlx::query(
        "INSERT INTO quota_reservations (doc_id, app_id, bytes, created_at, expires_at)
         VALUES ('doc-stale-2', ?1, 10, 0, -1)",
    )
    .bind(&app_id)
    .execute(ta.store.pool())
    .await
    .unwrap();
    let reaped = ta
        .store
        .reap_expired_reservations(dokumenq::util::unix_now())
        .await
        .unwrap();
    assert_eq!(reaped, 1);
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        1,
        "the live lease stays"
    );
}

#[tokio::test]
async fn apps_without_quotas_write_no_leases() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({})).await;
    let res = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 10_000, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 413, "still bounded by the per-object cap");
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        0,
        "quota-less apps write no lease rows"
    );
}
