//! OQ-3(i) client-bound put keys + the app-scoped 409 digest payload
//! (issue #23; docs/OFFLINE-SYNC.md §5.1/§5.3): a `put` intent MAY bind the
//! key the client already chose — the offline queue's enqueue-time UUID —
//! and a retried upload reconciles through `409 document_exists` carrying
//! the existing object's `{doc_id, size, sha256, mime}` (same app only).
//! Pinned here: the key grammar, the reconcile flow (exactly one document),
//! the app-scoping of the payload (no cross-app existence or content leak),
//! and the quota own-key rules (no double reserve, stale leases renew).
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
use dokumenq::util;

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

async fn request_bytes(
    ta: &TestApp,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    router_for(ta, uri)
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

/// Registers an app (optionally with aggregate quotas) via the real endpoint.
async fn register_app(ta: &TestApp, policy: Value) -> (String, String) {
    let res = request_bytes(
        ta,
        "POST",
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        &[("content-type", "application/json")],
        policy.to_string().into_bytes(),
    )
    .await;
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
    request_bytes(
        ta,
        "POST",
        "/v1/authorize",
        Some(secret),
        &[("content-type", "application/json")],
        intent.to_string().into_bytes(),
    )
    .await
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

/// The live byte count of the app's documents.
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

/// One audit count for an action/result pair.
async fn audit_count(ta: &TestApp, action: &str, result: &str) -> i64 {
    let row: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND result = ?2")
            .bind(action)
            .bind(result)
            .fetch_one(ta.store.pool())
            .await
            .unwrap();
    row.0
}

/// A standard put intent for the given client key.
fn put_intent(doc_id: Option<&str>, size: i64) -> Value {
    let mut intent = json!({
        "method": "put",
        "size": size,
        "mime": "application/octet-stream",
        "subject": "s",
    });
    if let Some(doc_id) = doc_id {
        intent["doc_id"] = json!(doc_id);
    }
    intent
}

/// Uploads `payload` to the signed URL (the signed `t=` is the declaration;
/// the header is advisory, §2.6).
async fn signed_put(ta: &TestApp, url: &str, payload: &[u8]) -> Response {
    request_bytes(
        ta,
        "PUT",
        &byte_uri(url),
        None,
        &[("content-type", "application/octet-stream")],
        payload.to_vec(),
    )
    .await
}

/// A v4-shaped UUID (the offline engine's enqueue-time id shape, §4 of the
/// sync spec).
const CLIENT_UUID: &str = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
/// A canonical uppercase Crockford ULID (the server-minted id shape).
const CLIENT_ULID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

#[tokio::test]
async fn put_intent_binds_the_client_doc_id() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({})).await;

    // UUID form: the response echoes the key (case-canonicalized) and the
    // upload lands under exactly that id.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200);
    let minted = body_json(res).await;
    assert_eq!(minted["doc_id"], CLIENT_UUID, "the client key is echoed");
    let url = minted["url"].as_str().unwrap().to_string();

    let payload = b"once";
    let res = signed_put(&ta, &url, payload).await;
    assert_eq!(res.status(), 201);
    let created = body_json(res).await;
    assert_eq!(created["doc_id"], CLIENT_UUID);
    assert_eq!(created["sha256"], util::sha256_hex(payload));
    let row: (String,) = sqlx::query_as("SELECT app_id FROM documents WHERE id = ?1")
        .bind(CLIENT_UUID)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, app_id, "the document row carries the client key");

    // ULID form: accepted as-is (uppercase canonical).
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_ULID), 4)).await;
    assert_eq!(res.status(), 200);
    assert_eq!(body_json(res).await["doc_id"], CLIENT_ULID);

    // Absent doc_id: unchanged §4.1 behavior — a fresh server-minted ULID.
    let res = authorize_put(&ta, &secret, put_intent(None, 4)).await;
    assert_eq!(res.status(), 200);
    let fresh = body_json(res).await["doc_id"].as_str().unwrap().to_string();
    assert_eq!(fresh.len(), 26, "fresh mints stay 26-char ULIDs");
    assert_ne!(fresh, CLIENT_ULID);
}

#[tokio::test]
async fn client_doc_id_shape_violations_are_typed_400s() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta, json!({})).await;

    let rejects: Vec<&str> = vec![
        "",                                      // empty (never silently replaced)
        "hello-world",                           // free text: not the key grammar
        "3f2504e0-4f89-41d3-9a0c-0305e82c330",   // 35 chars
        "3f2504e0-4f89-41d3-9a0c-0305e82c33011", // 37 chars
        "3f2504e04f8941d39a0c0305e82c3301",      // unhyphenated UUID
        "3f2504e0-4f89-41d3-9a0c-0305e82c330g",  // non-hex nibble
        "3f2504e0-4f894-1d39-a0c0-305e82c33011", // wrong hyphen positions
        "01ARZ3NDEKTSV4RRFFQ69G5FA",             // 25 chars
        "01ARZ3NDEKTSV4RRFFQ69G5FAVV",           // 27 chars
        "01ARZ3NDEKTSV4RRFFQ69G5FAI",            // Crockford excludes I
        "01ARZ3NDEKTSV4RRFFQ69G5FAO",            // …and O
        "01ARZ3NDEKTSV4RRFFQ69G5F|V",            // separator-bearing
    ];
    for doc_id in &rejects {
        let res = authorize_put(&ta, &secret, put_intent(Some(doc_id), 4)).await;
        assert_eq!(res.status(), 400, "doc_id {doc_id:?} must be a typed 400");
        let body = body_json(res).await;
        assert_eq!(body["error"]["code"], "bad_request", "{doc_id:?}");
    }
    // Overlong input (129 bytes) — the canonical cap, rejected by the shape.
    let res = authorize_put(&ta, &secret, put_intent(Some(&"a".repeat(129)), 4)).await;
    assert_eq!(res.status(), 400);

    // Nothing minted, nothing reserved: the 400s precede both.
    assert_eq!(audit_count(&ta, "authorize.mint", "ok").await, 0);
    assert_eq!(
        audit_count(&ta, "authorize.reject", "bad_request").await,
        13
    );

    // The grammar is PUT-only: a get intent is unchanged (§4.1 — an unknown
    // get target is the uniform 404, not a 400).
    let res = request_bytes(
        &ta,
        "POST",
        "/v1/authorize",
        Some(&secret),
        &[("content-type", "application/json")],
        json!({"method": "get", "doc_id": "weird-id", "subject": "s"})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(res.status(), 404, "get intents keep the §4.1 contract");
}

/// The §5.1 exactly-once flow: a retried upload whose first response was
/// lost re-authorizes the SAME key, hits the replay guard, and reconciles
/// from the payload digest — one document, never two.
#[tokio::test]
async fn digest_match_retry_yields_exactly_one_document() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({})).await;

    let payload = b"once";
    let declared = json!({
        "method": "put",
        "doc_id": CLIENT_UUID,
        "size": 4,
        "mime": "application/octet-stream",
        "sha256": util::sha256_hex(payload),
        "subject": "s",
    });
    let res = authorize_put(&ta, &secret, declared.clone()).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = signed_put(&ta, &url, payload).await;
    assert_eq!(res.status(), 201, "the first upload commits");

    // The lost-response retry: same intent (same client key), fresh URL.
    let res = authorize_put(&ta, &secret, declared).await;
    assert_eq!(
        res.status(),
        200,
        "the reconcile authorize succeeds lease-free (no double reserve)"
    );
    let retry = body_json(res).await;
    assert_eq!(retry["doc_id"], CLIENT_UUID);
    let url = retry["url"].as_str().unwrap().to_string();

    let res = signed_put(&ta, &url, payload).await;
    assert_eq!(res.status(), 409);
    let conflict = body_json(res).await;
    assert_eq!(conflict["error"]["code"], "document_exists");
    // The payload mirrors the 201 body's fields, sourced from `documents`.
    assert_eq!(conflict["error"]["existing"]["doc_id"], CLIENT_UUID);
    assert_eq!(conflict["error"]["existing"]["size"], 4);
    assert_eq!(
        conflict["error"]["existing"]["sha256"],
        util::sha256_hex(payload),
        "digest match = already-synced (§5.3: reconcile as committed)"
    );
    assert_eq!(
        conflict["error"]["existing"]["mime"],
        "application/octet-stream"
    );

    // Exactly one document, one ok row, one conflict row.
    let rows: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM documents WHERE app_id = ?1")
        .bind(&app_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(rows.0, 1, "the retry must not create a second document");
    assert_eq!(audit_count(&ta, "object.put", "ok").await, 1);
    assert_eq!(audit_count(&ta, "object.put.reject", "conflict").await, 1);
}

/// The engine's other 409 branch (§5.3): same key, different bytes —
/// permanent conflict, the first upload is never overwritten.
#[tokio::test]
async fn digest_mismatch_retry_conflicts_without_overwrite() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta, json!({})).await;

    let first = b"once";
    let res = authorize_put(
        &ta,
        &secret,
        json!({
            "method": "put",
            "doc_id": CLIENT_UUID,
            "size": 4,
            "mime": "application/octet-stream",
            "sha256": util::sha256_hex(first),
            "subject": "s",
        }),
    )
    .await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    assert_eq!(signed_put(&ta, &url, first).await.status(), 201);

    // Same key, different bytes: the guard answers the STORED digest.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = signed_put(&ta, &url, b"dual").await;
    assert_eq!(res.status(), 409);
    let conflict = body_json(res).await;
    assert_eq!(
        conflict["error"]["existing"]["sha256"],
        util::sha256_hex(first),
        "mismatch = permanent conflict (§5.3), never an overwrite"
    );
    let row: (String,) = sqlx::query_as("SELECT sha256 FROM documents WHERE id = ?1")
        .bind(CLIENT_UUID)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, util::sha256_hex(first), "first upload wins");
}

/// The payload is app-scoped by construction (§2.3): a foreign app gets the
/// SAME bare conflict as before — and its authorize of a foreign-held key
/// is indistinguishable from a fresh one (it reserves and can 413 exactly
/// like a fresh key), so authorize never becomes a cross-app existence
/// oracle.
#[tokio::test]
async fn the_409_payload_is_app_scoped() {
    let ta = setup().await;
    let (app_a, secret_a) = register_app(&ta, json!({ "quota_bytes": 1000 })).await;
    let (app_b, secret_b) = register_app(&ta, json!({ "quota_bytes": 1000 })).await;

    // App A commits the document under its client key.
    let res = authorize_put(&ta, &secret_a, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let payload = b"once";
    assert_eq!(signed_put(&ta, &url, payload).await.status(), 201);

    // App B binds the same key: authorize succeeds like a fresh key — and
    // RESERVES like one (a quota-carrying app must not skip here, or the
    // 200-vs-413 difference would leak existence across apps).
    let res = authorize_put(&ta, &secret_b, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(
        res.status(),
        200,
        "a foreign-held key looks fresh at authorize"
    );
    let minted = body_json(res).await;
    assert_eq!(
        reservation_count(&ta, &app_b).await,
        1,
        "foreign keys reserve exactly like fresh ones (no skip, no oracle)"
    );
    let url_b = minted["url"].as_str().unwrap().to_string();
    let res = signed_put(&ta, &url_b, payload).await;
    assert_eq!(res.status(), 409);
    let conflict = body_json(res).await;
    assert_eq!(conflict["error"]["code"], "document_exists");
    assert!(
        conflict["error"].get("existing").is_none(),
        "the SAME generic 409 as before for a foreign app (no payload leak): {conflict}"
    );
    assert_eq!(
        reservation_count(&ta, &app_b).await,
        0,
        "the lease released"
    );

    // The quota-413 answer is likewise uniform: a foreign key over quota
    // fails exactly like a fresh key over quota.
    let (_app_c, secret_c) = register_app(&ta, json!({ "quota_bytes": 2 })).await;
    let res = authorize_put(&ta, &secret_c, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(
        res.status(),
        413,
        "foreign-held keys cannot dodge the quota"
    );
    assert_eq!(body_json(res).await["error"]["message"], "quota exceeded");

    // App A's own retry carries the payload.
    let res = authorize_put(&ta, &secret_a, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200);
    assert_eq!(reservation_count(&ta, &app_a).await, 0, "own key: no lease");
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = signed_put(&ta, &url, payload).await;
    assert_eq!(res.status(), 409);
    let conflict = body_json(res).await;
    assert_eq!(conflict["error"]["existing"]["doc_id"], CLIENT_UUID);
    assert_eq!(
        conflict["error"]["existing"]["sha256"],
        util::sha256_hex(payload)
    );

    // Soft-deleted rows keep the id reserved forever (§5.1) — and the own-app
    // payload still reconciles against them.
    let res = request_bytes(
        &ta,
        "DELETE",
        &format!("/v1/documents/{CLIENT_UUID}"),
        Some(&secret_a),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 200);
    let res = authorize_put(&ta, &secret_a, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200, "a deleted row still skips the reserve");
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = signed_put(&ta, &url, payload).await;
    assert_eq!(res.status(), 409, "doc_ids are taken forever (§5.1)");
    let conflict = body_json(res).await;
    assert_eq!(
        conflict["error"]["existing"]["sha256"],
        util::sha256_hex(payload),
        "own-app payload, deleted row included"
    );
}

/// Quota own-key rule 1 (issue #23 item 3): a committed doc_id re-authorizes
/// lease-free — the retry reconciles through the 409 even at a full quota,
/// and the app's ledger never sees the size twice.
#[tokio::test]
async fn re_authorizing_a_committed_doc_id_does_not_double_reserve() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;

    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 60)).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let payload = [7u8; 60];
    assert_eq!(signed_put(&ta, &url, &payload).await.status(), 201);
    assert_eq!(live_bytes(&ta, &app_id).await, 60);
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        0,
        "settled at commit"
    );

    // The reconcile authorize: 60 live + 60 "new" would breach the 100 limit
    // if the own key double-reserved — it must succeed lease-free instead.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 60)).await;
    assert_eq!(
        res.status(),
        200,
        "own key: no second lease, no spurious 413"
    );
    assert_eq!(reservation_count(&ta, &app_id).await, 0);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    assert_eq!(signed_put(&ta, &url, &payload).await.status(), 409);
    assert_eq!(live_bytes(&ta, &app_id).await, 60, "nothing new landed");
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        0,
        "nothing to release"
    );

    // The ledger is intact: a fresh 50 still 413s against the live 60.
    let res = authorize_put(&ta, &secret, put_intent(None, 50)).await;
    assert_eq!(res.status(), 413);
    assert_eq!(body_json(res).await["error"]["message"], "quota exceeded");
}

/// Quota own-key rule 2 (issue #23 item 3): re-authorizing a key whose
/// earlier attempt left a live lease RENEWS that lease (the own-lease
/// exclusion at reserve time) — never a duplicate row, never a PK 500.
#[tokio::test]
async fn a_stale_lease_on_a_reused_doc_id_is_renewed_not_duplicated() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta, json!({ "quota_bytes": 100 })).await;

    // First attempt: the lease is taken, the upload never happens.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 60)).await;
    assert_eq!(res.status(), 200);
    assert_eq!(reservation_count(&ta, &app_id).await, 1);

    // The retry (client re-authorize of the same key): the own lease is
    // renewed at the new descriptor — one row, not two, and no 500.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 40)).await;
    assert_eq!(res.status(), 200);
    let row: (i64,) = sqlx::query_as("SELECT bytes FROM quota_reservations WHERE doc_id = ?1")
        .bind(CLIENT_UUID)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, 40, "the lease was renewed at the new descriptor");
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        1,
        "renewed, not duplicated"
    );

    // The upload then commits and settles the renewed lease.
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let payload = [7u8; 40];
    assert_eq!(signed_put(&ta, &url, &payload).await.status(), 201);
    assert_eq!(live_bytes(&ta, &app_id).await, 40);
    assert_eq!(
        reservation_count(&ta, &app_id).await,
        0,
        "settled at commit"
    );
}

/// M1X-A1 (review of #24): the two PUT responses a browser client must be
/// able to READ cross-origin — the reconcile 409 (this PR's deliverable)
/// and the 201 (the §6 digest verification) — carry the §2.6 CORS echo for
/// a MATCHED Origin, or a `mode: 'cors'` fetch rejects with TypeError and
/// the offline engine could never observe the answer (its §5.3 table would
/// misclassify it retryable(network)). tower oneshot is server-side and
/// would not fail without the echo, so the header is asserted explicitly.
#[tokio::test]
async fn put_409_and_201_carry_the_cors_echo_for_matched_origins() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(
        &ta,
        json!({ "allowed_origins": ["https://rumaq.test", "https://bayiq.test"] }),
    )
    .await;
    let matched = "https://rumaq.test";
    let unmatched = "https://evil.test";

    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let payload = b"once";

    // The 201 echoes the MATCHED origin.
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        None,
        &[
            ("content-type", "application/octet-stream"),
            ("origin", matched),
        ],
        payload.to_vec(),
    )
    .await;
    assert_eq!(res.status(), 201);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some(matched),
        "the 201 must be readable cross-origin (§2.6 echo)"
    );

    // The reconcile 409 echoes it too — the retrying client compares
    // error.existing.sha256 in the browser.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_UUID), 4)).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        None,
        &[
            ("content-type", "application/octet-stream"),
            ("origin", matched),
        ],
        payload.to_vec(),
    )
    .await;
    assert_eq!(res.status(), 409);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some(matched),
        "the reconcile answer must be readable cross-origin (M1X-A1)"
    );
    let conflict = body_json(res).await;
    assert_eq!(
        conflict["error"]["existing"]["sha256"],
        util::sha256_hex(payload)
    );

    // An UNMATCHED origin gets no echo (never `*`) — the browser blocks the
    // body, exactly as the GET/HEAD convention behaves.
    let res = authorize_put(&ta, &secret, put_intent(Some(CLIENT_ULID), 4)).await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        None,
        &[
            ("content-type", "application/octet-stream"),
            ("origin", unmatched),
        ],
        b"data".to_vec(),
    )
    .await;
    assert_eq!(res.status(), 201);
    assert!(
        res.headers().get("access-control-allow-origin").is_none(),
        "no echo for an origin outside the allowlist (§2.6: never *)"
    );
}
