//! End-to-end byte-path tests over the §6 signed-URL surface: signed PUT
//! (streaming upload, size cap, magic-byte sniff, manifest + audit records)
//! and signed GET (uniform-response gate, disposition, streaming response).
//! Synthetic secret material only, generated in this file (§5.9).

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderValue, Request};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::Row;
use tower::ServiceExt;

use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::{NewDocument, Store, SubjectKind};
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Disposition, Method, MintRequest, Signer, SigningKey, UrlToken};
use dokumenq::storage::ObjectStore;
use dokumenq::util;

/// The one response every byte-endpoint gate rejection must produce
/// (R-A2 of issue #5).
const UNIFORM_404_BODY: &[u8] = br#"{"error":{"code":"not_found","message":"document not found"}}"#;

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    signer: Signer,
    objects: ObjectStore,
    data_root: PathBuf,
    _dir: tempfile::TempDir,
}

async fn setup() -> TestApp {
    setup_with_attestation(false).await
}

/// `attestation` provisions the §5.4 vps-written LUKS attestation file the
/// config points at (the runtime identity-gate fixture).
async fn setup_with_attestation(attestation: bool) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_root: PathBuf = dir.path().join("root");
    let attestation_file = data_root.join("config").join("at-rest.attestation");
    if attestation {
        std::fs::create_dir_all(attestation_file.parent().unwrap()).unwrap();
        std::fs::write(&attestation_file, "synthetic attestation fixture").unwrap();
    }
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
        at_rest_attestation_file: attestation.then(|| attestation_file.clone()),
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
    let objects = ObjectStore::new(&data_root);
    let limiter = Arc::new(RateLimiter::new(config.rate_limits));
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer: signer.clone(),
        admin_token: AdminToken::from_bytes(b"synthetic-admin-token-0123456789abcdef".to_vec())
            .unwrap(),
        objects: objects.clone(),
        limiter,
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    let app = public_router(state.clone()).layer(MockConnectInfo(
        "127.0.0.1:4242".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let admin = admin_router(state).layer(MockConnectInfo(
        "127.0.0.1:4242".parse::<std::net::SocketAddr>().unwrap(),
    ));
    TestApp {
        app,
        admin,
        store,
        signer,
        objects,
        data_root,
        _dir: dir,
    }
}

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

/// The §2.5.2 listener split: internal/admin paths live on the admin
/// listener router, everything else on the public one.
fn router_for(ta: &TestApp, uri: &str) -> Router {
    if uri.starts_with("/v1/internal") {
        ta.admin.clone()
    } else {
        ta.app.clone()
    }
}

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

async fn body_bytes(response: Response) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

async fn body_json(response: Response) -> Value {
    let bytes = body_bytes(response).await;
    serde_json::from_slice(&bytes).expect("JSON body")
}

/// Registers an app through the real endpoint.
async fn register_app(ta: &TestApp) -> (String, String) {
    let res = post_json(ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), &json!({})).await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// Authorizes an upload (§6 put intent) and returns (url, doc_id).
async fn authorize_put(ta: &TestApp, secret: &str, intent: Value) -> (String, String) {
    let res = post_json(ta, "/v1/authorize", Some(secret), &intent).await;
    assert_eq!(res.status(), 200, "authorize must succeed: {intent}");
    let body = body_json(res).await;
    (
        body["url"].as_str().unwrap().to_string(),
        body["doc_id"].as_str().unwrap().to_string(),
    )
}

/// Extracts the path?query part of an absolute minted URL for router calls.
fn byte_uri(url: &str) -> String {
    url.split_once("/v1/o/")
        .map(|(_, rest)| format!("/v1/o/{rest}"))
        .expect("minted URL carries the byte path")
}

/// Standard PUT headers for a payload.
fn put_headers(content_type: &str, payload_len: usize) -> Vec<(&'static str, String)> {
    vec![
        ("content-type", content_type.to_string()),
        ("content-length", payload_len.to_string()),
    ]
}

fn owned(headers: &[(&'static str, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

// ---------------------------------------------------------------------------
// Signed PUT round trip (§2.4 step 4, §5.3, §3.2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signed_put_round_trip_records_manifest_object_refs_and_audit() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let payload = b"hello dokumenq".to_vec();
    let intent = json!({
        "method": "put",
        "size": payload.len(),
        "mime": "application/octet-stream",
        "collection": "vault docs",
        "subject": "household:1",
        "ttl": 60,
    });
    let (url, doc_id) = authorize_put(&ta, &secret, intent).await;

    let mut headers = put_headers("application/octet-stream", payload.len());
    headers.push((
        "content-disposition",
        "attachment; filename=\"../../evil notes.txt\"".to_string(),
    ));
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &owned(&headers)
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>(),
        payload.clone(),
    )
    .await;
    assert_eq!(res.status(), 201, "upload must complete");
    let created = body_json(res).await;
    let expected_sha = util::sha256_hex(&payload);
    assert_eq!(created["doc_id"], doc_id);
    assert_eq!(created["sha256"], expected_sha);
    assert_eq!(created["size"], payload.len());
    assert_eq!(created["mime"], "application/octet-stream");

    // §3.1: object at the content-addressed path, mode 0600, byte-identical.
    let object_path = ta.objects.object_path(&expected_sha).unwrap();
    let stored = std::fs::read(&object_path).unwrap();
    assert_eq!(stored, payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&object_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // §3.2: documents row (mime/size/sha/filename sanitized; collection and
    // subject_tag came through the signed URL).
    let row = sqlx::query("SELECT app_id, collection, owner_subject, filename, mime, size, sha256, home_node FROM documents WHERE id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("app_id"), app_id);
    assert_eq!(row.get::<String, _>("collection"), "vault docs");
    assert_eq!(
        row.get::<String, _>("owner_subject"),
        ta.signer.subject_tag("household:1"),
        "byte path records the subject_tag, never a raw subject (§2.4)"
    );
    assert_eq!(row.get::<String, _>("filename"), "evil notes.txt");
    assert_eq!(row.get::<String, _>("mime"), "application/octet-stream");
    assert_eq!(row.get::<i64, _>("size"), payload.len() as i64);
    assert_eq!(row.get::<String, _>("sha256"), expected_sha);
    assert_eq!(row.get::<String, _>("home_node"), "node-test");

    // §3.2: object_refs row (refcount by sha).
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE sha256 = ?1")
        .bind(&expected_sha)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 1);

    // §5.5: audited, with app + subject_tag + doc + node + ip.
    let audit = sqlx::query(
        "SELECT app_id, subject_tag, document_id, node, ip, result FROM audit_log
         WHERE action = 'object.put'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(audit.get::<String, _>("app_id"), app_id);
    assert_eq!(
        audit.get::<String, _>("subject_tag"),
        ta.signer.subject_tag("household:1")
    );
    assert_ne!(audit.get::<String, _>("subject_tag"), "household:1");
    assert_eq!(audit.get::<String, _>("document_id"), doc_id);
    assert_eq!(audit.get::<String, _>("node"), "node-test");
    assert_eq!(audit.get::<String, _>("ip"), "127.0.0.1");
    assert_eq!(audit.get::<String, _>("result"), "ok");
}

#[tokio::test]
async fn signed_put_enforces_the_cap_again_while_streaming() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    // Authorize a legitimate small size (authorize enforces the cap itself,
    // §2.3), then send 1_500 actual bytes with no Content-Length header:
    // only the streaming cap can catch this (§5.3 "again while streaming").
    let (url, doc_id) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 100, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    // No Content-Length header: only the streaming cap can catch this.
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "application/octet-stream")],
        vec![b'x'; 1_500],
    )
    .await;
    assert_eq!(
        res.status(),
        413,
        "streaming cap must abort the upload (§5.3)"
    );
    assert_eq!(
        body_json(res).await["error"]["message"],
        "size exceeds the upload cap"
    );
    // No manifest row and no leftover temp files.
    assert!(
        ta.store
            .find_document_any_state(&doc_id)
            .await
            .unwrap()
            .is_none()
    );
    let tmp_leftovers: Vec<_> = std::fs::read_dir(ta.data_root.join("data").join("tmp"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(tmp_leftovers.is_empty(), "temp files must be cleaned up");
    let audit = sqlx::query("SELECT result FROM audit_log WHERE action = 'object.put.reject'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(audit.get::<String, _>("result"), "too_large");
}

#[tokio::test]
async fn authorize_rejects_intents_over_the_upload_cap() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "put", "size": 4000, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 413, "§2.3: quota enforced at authorize");
    assert_eq!(
        ta.store.audit_action_count("authorize.mint").await.unwrap(),
        0
    );
}

#[tokio::test]
async fn signed_put_rejects_a_lying_content_length_before_reading_the_body() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let (url, _doc_id) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 10, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    // Content-Length declares 1_001 (> cap 1_000) — rejected before the body.
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[
            ("content-type", "application/octet-stream"),
            ("content-length", "1001"),
        ],
        b"tiny".to_vec(),
    )
    .await;
    assert_eq!(res.status(), 413, "Content-Length pre-check (§5.3)");
    assert_eq!(
        ta.store.audit_action_count("object.put").await.unwrap(),
        0,
        "rejected upload must not manifest"
    );
}

#[tokio::test]
async fn signed_put_rejects_wrong_content_type_with_typed_errors() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];

    // Declared PNG, text bytes → mismatch, 415, never override (§5.3).
    let (url, _doc) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 5, "mime": "image/png", "subject": "s"}),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "image/png")],
        b"hello".to_vec(),
    )
    .await;
    assert_eq!(res.status(), 415);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "content does not match the declared type"
    );
    // Nothing may leak into the object store for a rejected upload (§5.3).
    let tmp_leftovers: Vec<_> = std::fs::read_dir(ta.data_root.join("data").join("tmp"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(tmp_leftovers.is_empty());
    let audit = sqlx::query("SELECT result FROM audit_log WHERE action = 'object.put.reject'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(audit.get::<String, _>("result"), "content_mismatch");

    // Declared text/plain, PNG bytes → mismatch too.
    let (url, _doc) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 12, "mime": "text/plain", "subject": "s"}),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "text/plain")],
        PNG.to_vec(),
    )
    .await;
    assert_eq!(res.status(), 415);

    // Declared text/html → not on the §5.3 allowlist, rejected at AUTHORIZE
    // (the signed descriptor cannot carry a non-allowlisted mime at all —
    // amendment 1 moves the gate before the mint; §2.4, §5.3).
    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "put", "size": 5, "mime": "text/html", "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 415);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "unsupported media type"
    );

    // No document survived any of the three rejects.
    assert_eq!(ta.store.audit_action_count("object.put").await.unwrap(), 0);
}

#[tokio::test]
async fn signed_put_accepts_the_allowlist_and_verifies_declared_sha256() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    const PNG: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I',
    ];
    let good_sha = util::sha256_hex(PNG);

    // Declared PNG with real PNG bytes → accepted (§5.3 allowlist).
    let (url, doc_id) = authorize_put(
        &ta,
        &secret,
        json!({
            "method": "put",
            "size": PNG.len(),
            "mime": "image/png",
            "sha256": good_sha,
            "subject": "s"
        }),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "image/png")],
        PNG.to_vec(),
    )
    .await;
    assert_eq!(res.status(), 201);
    assert_eq!(body_json(res).await["sha256"], good_sha);

    // octet-stream passthrough accepts arbitrary binary (no magic to check).
    let (url, _doc) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 4, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "APPLICATION/OCTET-STREAM; charset=binary")],
        vec![0x00, 0xFF, 0x10, 0x80],
    )
    .await;
    assert_eq!(res.status(), 201, "octet-stream is the untyped passthrough");
    let created = body_json(res).await;
    assert_eq!(
        created["mime"], "application/octet-stream",
        "mime normalized"
    );

    // Declared sha256 that doesn't match the bytes → typed rejection (§6).
    let (url, _doc) = authorize_put(
        &ta,
        &secret,
        json!({
            "method": "put",
            "size": PNG.len(),
            "mime": "image/png",
            "sha256": "a".repeat(64),
            "subject": "s"
        }),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "image/png")],
        PNG.to_vec(),
    )
    .await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "content does not match the declared digest"
    );
    assert_eq!(
        ta.store.audit_action_count("object.put").await.unwrap(),
        2,
        "only the two honest uploads manifested"
    );
    assert!(!doc_id.is_empty());
}

/// R2-B1: the classified kind is the single source of truth for the recorded
/// mime — the `image/jpg` alias normalizes to `image/jpeg` in the response
/// and the manifest, so what was sniffed is what gets stored and served.
#[tokio::test]
async fn signed_put_records_the_canonical_mime_for_aliased_declarations() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    const JPEG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    let (url, doc_id) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": JPEG.len(), "mime": "image/jpg", "subject": "s"}),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "image/jpg")],
        JPEG.to_vec(),
    )
    .await;
    assert_eq!(res.status(), 201);
    let created = body_json(res).await;
    assert_eq!(
        created["mime"], "image/jpeg",
        "alias normalizes at the classifier"
    );
    let stored_mime: (String,) = sqlx::query_as("SELECT mime FROM documents WHERE id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(stored_mime.0, "image/jpeg");
}

/// R2-A1: two concurrent PUTs of the same signed URL — the pre-check cannot
/// close that interleaving, so the documents PK is the authoritative guard:
/// exactly one 201 and one typed 409, each with its audit row, never a 500.
#[tokio::test]
async fn concurrent_replays_yield_one_201_and_one_typed_409_with_audit_rows() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let payload = b"raced bytes".to_vec();
    let (url, doc_id) = authorize_put(
        &ta,
        &secret,
        json!({
            "method": "put",
            "size": payload.len(),
            "mime": "application/octet-stream",
            "subject": "s"
        }),
    )
    .await;
    let uri = byte_uri(&url);
    let headers = [("content-type", "application/octet-stream")];

    let (a, b) = tokio::join!(
        request_bytes(&ta, "PUT", &uri, &headers, payload.clone()),
        request_bytes(&ta, "PUT", &uri, &headers, payload.clone()),
    );
    let mut statuses = [a.status(), b.status()];
    statuses.sort();
    assert_eq!(
        statuses,
        [
            axum::http::StatusCode::CREATED,
            axum::http::StatusCode::CONFLICT
        ],
        "exactly one winner, one typed conflict — no 500"
    );

    // The winner's manifest row stands; the loser rolled back cleanly.
    let row: (String, i64) = sqlx::query_as("SELECT sha256, size FROM documents WHERE id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, util::sha256_hex(&payload));
    assert_eq!(row.1, payload.len() as i64);
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE document_id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 1);

    // Audit rows for both outcomes (§5.5): one ok, one conflict.
    let ok: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM audit_log WHERE action = 'object.put' AND result = 'ok'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap()
    .get("n");
    let conflicts: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM audit_log
         WHERE action = 'object.put.reject' AND result = 'conflict'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap()
    .get("n");
    assert_eq!((ok, conflicts), (1, 1), "both outcomes audited");
}

#[tokio::test]
async fn signed_put_rejects_replayed_urls_and_missing_content_type_and_empty_bodies() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let payload = b"once".to_vec();
    let (url, doc_id) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 4, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    let headers = [("content-type", "application/octet-stream")];
    let first = request_bytes(&ta, "PUT", &byte_uri(&url), &headers, payload.clone()).await;
    assert_eq!(first.status(), 201);

    // Replay within the TTL: the doc_id already names a live document (§4.1
    // fresh-ULID mint) → typed conflict, no overwrite.
    let replay = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &headers,
        b"different!".to_vec(),
    )
    .await;
    assert_eq!(replay.status(), 409);
    assert_eq!(
        body_json(replay).await["error"]["message"],
        "document already exists"
    );
    let row: (String,) = sqlx::query_as("SELECT sha256 FROM documents WHERE id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, util::sha256_hex(&payload), "first upload wins");
    let conflicts: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM audit_log
         WHERE action = 'object.put.reject' AND result = 'conflict'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap()
    .get("n");
    assert_eq!(conflicts, 1, "replay is audited");

    // Missing Content-Type HEADER → still succeeds: on the signed-PUT path
    // the declaration lives in the signed `t=` (§2.6), the header is
    // advisory. The recorded mime is the signed one.
    let (url2, doc2) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 4, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    let res = request_bytes(&ta, "PUT", &byte_uri(&url2), &[], payload.clone()).await;
    assert_eq!(res.status(), 201);
    assert_eq!(body_json(res).await["mime"], "application/octet-stream");
    let row: (String,) = sqlx::query_as("SELECT mime FROM documents WHERE id = ?1")
        .bind(&doc2)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, "application/octet-stream");

    // Empty body → 400.
    let (url3, _doc) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 4, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url3),
        &[("content-type", "application/octet-stream")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "upload body is empty"
    );
}

// ---------------------------------------------------------------------------
// Signed GET round trip (§6)
// ---------------------------------------------------------------------------

/// Seeds a document + object through the sanctioned store APIs.
async fn seed_document(ta: &TestApp, app_id: &str, doc_id: &str, payload: &[u8], filename: &str) {
    let mut writer = ta.objects.writer(1_000).await.unwrap();
    writer.write(payload).await.unwrap();
    let stored = writer.finish().await.unwrap();
    ta.store
        .record_upload(
            NewDocument {
                id: doc_id,
                app_id,
                collection: Some("vault"),
                owner_subject: "seedtag",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename,
                mime: "application/octet-stream",
                size: i64::try_from(stored.size).unwrap(),
                sha256: &stored.sha256,
                home_node: "node-test",
                created_at: 1,
            },
            dokumenq::manifest::AuditEntry {
                node: "node-test",
                app_id: Some(app_id),
                subject_tag: Some("seedtag"),
                action: "object.put",
                document_id: Some(doc_id),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn signed_get_round_trip_streams_bytes_with_correct_headers() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let payload = b"served bytes \xF0\x9F\x93\x84".to_vec();
    seed_document(&ta, &app_id, "doc-roundtrip", &payload, "report.pdf").await;

    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": "doc-roundtrip", "subject": "household:9"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let url = body_json(res).await["url"].as_str().unwrap().to_string();

    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 200);
    assert_eq!(body_bytes(res).await, payload);

    // Re-request to inspect headers (body was consumed above).
    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    let headers = res.headers().clone();
    assert_eq!(body_bytes(res).await, payload);
    assert_eq!(
        headers.get("content-type").unwrap(),
        HeaderValue::from_static("application/octet-stream")
    );
    assert_eq!(
        headers.get("content-length").unwrap(),
        &payload.len().to_string()
    );
    assert_eq!(
        headers.get("cache-control").unwrap(),
        HeaderValue::from_static("private, no-store"),
        "§6: Cache-Control: private, no-store"
    );
    assert_eq!(
        headers.get("content-disposition").unwrap(),
        HeaderValue::from_static("attachment; filename=\"report.pdf\""),
        "attachment is the default disposition (§6)"
    );
    assert_eq!(
        headers.get("x-content-type-options").unwrap(),
        HeaderValue::from_static("nosniff")
    );

    // §5.5: success row with the verified subject_tag.
    let audit = sqlx::query(
        "SELECT app_id, subject_tag, document_id, result FROM audit_log WHERE action = 'object.get'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(audit.get::<String, _>("app_id"), app_id);
    assert_eq!(
        audit.get::<String, _>("subject_tag"),
        ta.signer.subject_tag("household:9")
    );
    assert_eq!(audit.get::<String, _>("document_id"), "doc-roundtrip");
    assert_eq!(audit.get::<String, _>("result"), "ok");
}

#[tokio::test]
async fn signed_get_honors_inline_disposition_and_sanitizes_filenames() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        "doc-inline",
        b"inline me",
        "we\"ird\tname.txt",
    )
    .await;
    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({
            "method": "get",
            "doc_id": "doc-inline",
            "subject": "s",
            "disposition": "inline"
        }),
    )
    .await;
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let token = signed_token(&url);
    assert_eq!(token.disposition, Disposition::Inline, "d rides in the MAC");

    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    let headers = res.headers().clone();
    assert_eq!(res.status(), 200);
    let disposition = headers
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(disposition.starts_with("inline;"), "{disposition}");
    assert_eq!(
        disposition, "inline; filename=\"weirdname.txt\"",
        "sanitized basename (§5.3)"
    );
}

fn signed_token(url: &str) -> UrlToken {
    let (path, query) = url.split_once('?').unwrap();
    let doc_id = path.rsplit('/').next().unwrap();
    // The URL is percent-encoded; the router hands the handler the decoded
    // doc_id — mirror that here.
    let decoded = percent_encoding::percent_decode_str(doc_id)
        .decode_utf8()
        .unwrap()
        .into_owned();
    UrlToken::parse(&decoded, query).unwrap()
}

#[tokio::test]
async fn authorize_rejects_bad_disposition_collection_and_sha256_fields() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    for bad in [
        json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s", "disposition": "sneaky"}),
        json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s", "sha256": "nothex"}),
        json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s", "collection": "has|pipe"}),
        json!({"method": "put", "size": 1, "mime": "text/plain", "subject": "s", "collection": "tab\tbed"}),
    ] {
        let res = post_json(&ta, "/v1/authorize", Some(&secret), &bad).await;
        assert_eq!(res.status(), 400, "intent: {bad}");
    }
}

// ---------------------------------------------------------------------------
// R-A2: the uniform no-existence-leak gate (issue #5, §2.3, §5.2)
// ---------------------------------------------------------------------------

/// Every gate rejection — exists vs not vs expired vs bad-signature vs
/// method-mismatch vs foreign app vs deleted — must produce byte-identical
/// responses.
#[tokio::test]
async fn byte_gate_rejections_are_byte_identical_across_all_failure_classes() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta).await;
    seed_document(&ta, &app_id, "doc-real", b"secret bytes", "f.bin").await;

    // Baseline: unknown doc with a *valid* signature (minted directly — an
    // app can authorize only existing docs, but signatures outlive rows).
    let mint = |doc_id: &str, app: &str, method: Method| {
        // PUT mints structurally require the descriptor (§2.4 amendment-1);
        // the values are irrelevant here — every case below fails before
        // any descriptor enforcement.
        let (size, mime) = match method {
            Method::Put => (Some(12), Some("application/octet-stream")),
            Method::Get => (None, None),
        };
        ta.signer
            .mint(
                MintRequest {
                    method,
                    doc_id,
                    app_id: app,
                    subject: "attacker",
                    ttl_secs: None,
                    jti: None,
                    collection: None,
                    sha256: None,
                    size,
                    mime,
                    disposition: Disposition::Attachment,
                },
                util::unix_now(),
            )
            .unwrap()
    };
    let baseline = request_bytes(
        &ta,
        "GET",
        &byte_uri(&mint("doc-ghost", &app_id, Method::Get).url),
        &[],
        Vec::new(),
    )
    .await;
    let expected_status = baseline.status();
    assert_eq!(expected_status, 404);
    let expected_body = body_bytes(baseline).await;
    assert_eq!(expected_body, UNIFORM_404_BODY);

    let mut cases: Vec<(&str, Response)> = Vec::new();

    // 1. tampered mac (valid mint, one mac char flipped). R4-A2: the
    // mutation must GUARANTEE a byte difference — a fixed replacement char
    // is a no-op ~1/64 of the time (base64url alphabet, re-randomized per
    // run), which silently dissolves this test's premise (the "tampered"
    // URL verifies and serves 200). Flip against the current byte and pin
    // the difference before sending.
    let minted = mint("doc-real", &app_id, Method::Get);
    let mut tampered = minted.url.clone().into_bytes();
    let target = tampered.len() - 2;
    tampered[target] = if tampered[target] == b'x' { b'y' } else { b'x' };
    let tampered_url = String::from_utf8(tampered).unwrap();
    assert_ne!(
        tampered_url, minted.url,
        "the tamper must change the URL (R4-A2)"
    );
    cases.push((
        "tampered_mac",
        request_bytes(&ta, "GET", &byte_uri(&tampered_url), &[], Vec::new()).await,
    ));

    // 2. expired signature (minted in the past).
    let expired = ta
        .signer
        .mint(
            MintRequest {
                method: Method::Get,
                doc_id: "doc-real",
                app_id: &app_id,
                subject: "s",
                ttl_secs: Some(10),
                jti: None,
                collection: None,
                sha256: None,
                size: None,
                mime: None,
                disposition: Disposition::Attachment,
            },
            util::unix_now() - 11,
        )
        .unwrap();
    cases.push((
        "expired",
        request_bytes(&ta, "GET", &byte_uri(&expired.url), &[], Vec::new()).await,
    ));

    // 3. method mismatch (PUT signature used on the GET route).
    let put_minted = mint("doc-real", &app_id, Method::Put);
    cases.push((
        "method_mismatch",
        request_bytes(&ta, "GET", &byte_uri(&put_minted.url), &[], Vec::new()).await,
    ));

    // 4. malformed query (no signature parameters at all).
    cases.push((
        "malformed",
        request_bytes(&ta, "GET", "/v1/o/doc-real?garbage", &[], Vec::new()).await,
    ));

    // 5. unknown document (already the baseline case).
    cases.push((
        "unknown_doc",
        request_bytes(
            &ta,
            "GET",
            &byte_uri(&mint("doc-ghost-2", &app_id, Method::Get).url),
            &[],
            Vec::new(),
        )
        .await,
    ));

    // 6. foreign app (signature names an app that does not own the doc).
    cases.push((
        "foreign_app",
        request_bytes(
            &ta,
            "GET",
            &byte_uri(&mint("doc-real", "app_foreign", Method::Get).url),
            &[],
            Vec::new(),
        )
        .await,
    ));

    // 7. soft-deleted document.
    sqlx::query("UPDATE documents SET deleted_at = 2 WHERE id = 'doc-real'")
        .execute(ta.store.pool())
        .await
        .unwrap();
    cases.push((
        "deleted_doc",
        request_bytes(
            &ta,
            "GET",
            &byte_uri(&mint("doc-real", &app_id, Method::Get).url),
            &[],
            Vec::new(),
        )
        .await,
    ));

    // Byte-exact comparison across every case (headers stable too).
    let mut reference: Option<(u16, Vec<u8>, Option<String>)> = None;
    for (name, response) in cases {
        let status = response.status();
        let content_type = response
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_string());
        let body = body_bytes(response).await;
        let current = (status.as_u16(), body, content_type);
        match &reference {
            None => reference = Some(current),
            Some(expected) => assert_eq!(
                &current, expected,
                "case {name} diverges from the uniform response"
            ),
        }
    }
    let (_, body, content_type) = reference.unwrap();
    assert_eq!(body, UNIFORM_404_BODY);
    assert_eq!(content_type.as_deref(), Some("application/json"));

    // §5.5: every rejection class is audited with a distinguishing label —
    // server-side only; the client saw one response.
    let rows = sqlx::query("SELECT result, COUNT(*) AS n FROM audit_log WHERE action = 'object.get.reject' GROUP BY result")
        .fetch_all(ta.store.pool())
        .await
        .unwrap();
    let labels: Vec<String> = rows.iter().map(|r| r.get::<String, _>("result")).collect();
    for expected in [
        "bad_signature",
        "expired",
        "method_mismatch",
        "malformed",
        "not_found",
    ] {
        assert!(
            labels.contains(&expected.to_string()),
            "missing audit label {expected} in {labels:?}"
        );
    }
    // Presented (untrusted) subject tags never leak raw subjects.
    let raw = sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE subject_tag = 'attacker' OR subject_tag LIKE '%household%'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get::<i64, _>("n");
    assert_eq!(raw, 0, "no raw subject material in audit rows");
}

#[tokio::test]
async fn byte_endpoints_reject_unauthenticated_requests_without_leaking_state() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta).await;
    seed_document(&ta, &app_id, "doc-locked", b"locked", "f.bin").await;

    // No query parameters, wrong parameters, bogus mac — all one response.
    let res = request_bytes(&ta, "GET", "/v1/o/doc-locked", &[], Vec::new()).await;
    assert_eq!(res.status(), 404);
    let baseline = (res.status(), body_bytes(res).await);
    for uri in [
        "/v1/o/doc-locked?m=get",
        "/v1/o/doc-locked?m=get&e=1&a=app&u=tag&d=inline&mac=AAAA",
        "/v1/o/",
        "/v1/o",             // no doc_id at all
        "/v1/o/doc-locked/", // trailing slash → two segments, R2-A3
        "/v1/o/doc-locked/x/y",
    ] {
        let res = request_bytes(&ta, "GET", uri, &[], Vec::new()).await;
        assert_eq!(
            (res.status(), body_bytes(res).await),
            baseline,
            "{uri} must be indistinguishable"
        );
    }
    // Wrong-method shapes answer the same uniform body too (R2-A3): PATCH on
    // both the {doc_id} route and the subtree root.
    for (method, uri) in [
        ("PATCH", "/v1/o/doc-locked"),
        ("PATCH", "/v1/o/"),
        ("POST", "/v1/o/doc-locked"),
        ("DELETE", "/v1/o/doc-locked"),
    ] {
        let res = request_bytes(&ta, method, uri, &[], Vec::new()).await;
        assert_eq!(
            (res.status(), body_bytes(res).await),
            baseline,
            "{method} {uri} must be indistinguishable"
        );
    }
    // PUT with a GET signature → same uniform response.
    let (_app2, secret) = register_app(&ta).await;
    let (url, _doc) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 1, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    // Use the PUT URL on the GET route and vice versa.
    let get_url = url.replacen("m=put", "m=get", 1); // mac no longer matches
    let res = request_bytes(&ta, "GET", &byte_uri(&get_url), &[], Vec::new()).await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);
}

#[tokio::test]
async fn byte_get_fails_closed_when_audit_write_fails() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(&ta, &app_id, "doc-audit", b"payload", "f.bin").await;
    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": "doc-audit", "subject": "s"}),
    )
    .await;
    let url = body_json(res).await["url"].as_str().unwrap().to_string();

    // Break the audit path behind the service's back (pool test seam).
    sqlx::query("DROP TABLE audit_log")
        .execute(ta.store.pool())
        .await
        .unwrap();
    // §5.5 fail-closed: no audit row → no bytes leave the node.
    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 503);
    let body = body_json(res).await;
    assert_eq!(body["error"]["message"], "service temporarily unavailable");
}

#[tokio::test]
async fn byte_get_reports_missing_object_as_internal_corruption_not_404() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(&ta, &app_id, "doc-vanished", b"gone soon", "f.bin").await;
    // Remove the bytes behind the service's back.
    let row: (String,) = sqlx::query_as("SELECT sha256 FROM documents WHERE id = 'doc-vanished'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    std::fs::remove_file(ta.objects.object_path(&row.0).unwrap()).unwrap();

    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": "doc-vanished", "subject": "s"}),
    )
    .await;
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(
        res.status(),
        500,
        "corruption is a server fault, not a 404 oracle"
    );
    assert_eq!(body_json(res).await["error"]["message"], "internal error");
    let audit = sqlx::query("SELECT result FROM audit_log WHERE action = 'object.get.reject'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(audit.get::<String, _>("result"), "object_missing");
}

// ---------------------------------------------------------------------------
// R-B3: encoding-safe URL serialization end to end (issue #5)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn authorize_and_get_round_trip_special_character_doc_ids() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    // ? # & space % — the characters R-B3 calls out — plus '/'.
    let weird = "do c?x#y&z%1/p2";
    seed_document(&ta, &app_id, weird, b"weird id payload", "f.bin").await;

    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": weird, "subject": "s"}),
    )
    .await;
    assert_eq!(res.status(), 200, "mint must accept a valid weird doc_id");
    let url = body_json(res).await["url"].as_str().unwrap().to_string();

    // The minted URL path segment is fully percent-encoded.
    let (path, _query) = url.split_once('?').unwrap();
    let segment = path.rsplit('/').next().unwrap();
    assert!(segment.contains("%20"), "space encoded: {url}");
    assert!(segment.contains("%3F"), "? encoded: {url}");
    assert!(segment.contains("%23"), "# encoded: {url}");
    assert!(segment.contains("%26"), "& encoded: {url}");
    assert!(segment.contains("%25"), "% encoded: {url}");
    assert!(segment.contains("%2F"), "/ encoded: {url}");

    // The encoded URL serves the right bytes through the real router.
    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 200, "router must decode the segment back");
    assert_eq!(body_bytes(res).await, b"weird id payload");
}

#[tokio::test]
async fn signed_put_works_for_encoded_collections_and_declared_shas() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let payload = b"collection payload".to_vec();
    let sha = util::sha256_hex(&payload);
    let (url, doc_id) = authorize_put(
        &ta,
        &secret,
        json!({
            "method": "put",
            "size": payload.len(),
            "mime": "application/octet-stream",
            "collection": "vault #1 & notes",
            "sha256": sha,
            "subject": "s"
        }),
    )
    .await;
    assert!(
        url.contains("c=vault%20%231%20%26%20notes"),
        "collection encoded: {url}"
    );
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&url),
        &[("content-type", "application/octet-stream")],
        payload.clone(),
    )
    .await;
    assert_eq!(res.status(), 201);
    let row: (String,) = sqlx::query_as("SELECT collection FROM documents WHERE id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(
        row.0, "vault #1 & notes",
        "signed collection survives the wire"
    );
}

// ---------------------------------------------------------------------------
// §2.6 browser transfer contract: HEAD, CORS preflight, Range, ETag
// ---------------------------------------------------------------------------

/// Registers an app with a §2.6 CORS allowlist through the real endpoint.
async fn register_app_with_origins(ta: &TestApp, origins: &[&str]) -> (String, String) {
    let res = post_json(
        ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        &json!({ "allowed_origins": origins }),
    )
    .await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// A GET-signed URL for a seeded document.
async fn signed_get_url(ta: &TestApp, secret: &str, doc_id: &str) -> String {
    let res = post_json(
        ta,
        "/v1/authorize",
        Some(secret),
        &json!({"method": "get", "doc_id": doc_id, "subject": "household:9"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    body_json(res).await["url"].as_str().unwrap().to_string()
}

/// The §1.3 byte-identity, verified at the HEADER level (R6-A4/D1-A1): a
/// wrong-method probe on a routed `/v1/o/{doc_id}` path must be
/// indistinguishable from a gated 404 — status, body, and the ABSENCE of
/// the `Allow` header axum would otherwise stamp with the routed methods.
#[tokio::test]
async fn wrong_method_probes_stay_headerless_404s_on_the_byte_path() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(&ta, &app_id, "doc-allow", b"allow bytes", "a.bin").await;
    let url = signed_get_url(&ta, &secret, "doc-allow").await;
    let uri = byte_uri(&url);

    for (method, path, label) in [
        ("POST", uri.as_str(), "wrong method on a routed path"),
        ("DELETE", uri.as_str(), "another wrong method"),
        (
            "POST",
            "/v1/o/doc/extra/segments",
            "extra-segments route miss",
        ),
        ("PUT", "/v1/o/", "trailing-slash fallback"),
    ] {
        let res = request_bytes(&ta, method, path, &[], Vec::new()).await;
        assert_eq!(res.status(), 404, "{label}");
        assert!(
            res.headers().get("allow").is_none(),
            "{path} ({method}) stamped Allow — route existence leaked in header form"
        );
        assert_eq!(
            body_bytes(res).await,
            UNIFORM_404_BODY.to_vec(),
            "{label} must be byte-identical to the gated rejection"
        );
    }
}

#[tokio::test]
async fn signed_head_answers_headers_under_a_get_signature() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let payload = b"head-only bytes".to_vec();
    seed_document(&ta, &app_id, "doc-head", &payload, "head.pdf").await;
    let url = signed_get_url(&ta, &secret, "doc-head").await;

    let res = request_bytes(&ta, "HEAD", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(
        res.status(),
        200,
        "§2.6: HEAD answers under a get signature"
    );
    let headers = res.headers().clone();
    assert_eq!(body_bytes(res).await, Vec::<u8>::new(), "HEAD has no body");
    assert_eq!(
        headers.get("content-length").unwrap(),
        &payload.len().to_string()
    );
    assert_eq!(
        headers.get("content-disposition").unwrap(),
        HeaderValue::from_static("attachment; filename=\"head.pdf\"")
    );
    assert_eq!(
        headers.get("x-content-type-options").unwrap(),
        HeaderValue::from_static("nosniff"),
        "the §2.6 hygiene set rides on HEAD too"
    );
    assert_eq!(
        headers.get("etag").unwrap(),
        &HeaderValue::from_str(&format!("\"{}\"", util::sha256_hex(&payload))).unwrap()
    );

    // §6: the HEAD operation is audited as `object.head`.
    let row: (String,) = sqlx::query_as(
        "SELECT result FROM audit_log WHERE action = 'object.head' AND document_id = 'doc-head'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.0, "ok");

    // A PUT signature must NOT answer HEAD (method-scoped, §5.2).
    let (put_url, _doc_id) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 4, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    let res = request_bytes(&ta, "HEAD", &byte_uri(&put_url), &[], Vec::new()).await;
    // 404 with the body stripped (HEAD responses never carry one) — the
    // status is the contract; the body shape is pinned by the GET tests.
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, Vec::<u8>::new());
}

#[tokio::test]
async fn preflight_answers_before_the_signature_gate() {
    let ta = setup().await;
    let (_app_id, secret) = register_app_with_origins(&ta, &["https://app.example"]).await;
    seed_document(&ta, &_app_id, "doc-preflight", b"cors bytes", "c.pdf").await;
    let url = signed_get_url(&ta, &secret, "doc-preflight").await;
    let uri = byte_uri(&url);

    // A preflight carries NO signature: it is answered before the gate (§6).
    // The `a=` app id from the query names the allowlist.
    let res = request_bytes(
        &ta,
        "OPTIONS",
        &uri,
        &[("origin", "https://app.example")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 204);
    let headers = res.headers().clone();
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        HeaderValue::from_static("https://app.example"),
        "the MATCHED origin is echoed, never *"
    );
    assert_eq!(
        headers.get("access-control-allow-methods").unwrap(),
        HeaderValue::from_static("GET, PUT, HEAD, OPTIONS")
    );
    assert_eq!(
        headers.get("access-control-allow-headers").unwrap(),
        HeaderValue::from_static("content-type, content-disposition")
    );
    assert_eq!(
        headers.get("access-control-max-age").unwrap(),
        HeaderValue::from_static("600")
    );
    assert!(
        headers.get("access-control-allow-credentials").is_none(),
        "no credentials: the signed URL IS the credential (§2.6)"
    );

    // A foreign origin matches nothing → no CORS headers (the browser does
    // the blocking); the preflight itself still answers 204.
    let res = request_bytes(
        &ta,
        "OPTIONS",
        &uri,
        &[("origin", "https://evil.example")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 204);
    assert!(res.headers().get("access-control-allow-origin").is_none());

    // No Origin header → nothing to echo.
    let res = request_bytes(&ta, "OPTIONS", &uri, &[], Vec::new()).await;
    assert_eq!(res.status(), 204);
    assert!(res.headers().get("access-control-allow-origin").is_none());

    // The preflight writes NO audit rows (§6) — the rows present are the
    // setup's (register + mint + seed); the three preflights above add none.
    let rows: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(
        rows.0, 3,
        "a preflight (and its unsigned probe) is not audited"
    );
}

#[tokio::test]
async fn matched_origins_echo_on_byte_responses() {
    let ta = setup().await;
    let (app_id, secret) = register_app_with_origins(&ta, &["https://app.example"]).await;
    seed_document(&ta, &app_id, "doc-echo", b"echo bytes", "e.bin").await;
    let url = signed_get_url(&ta, &secret, "doc-echo").await;

    // GET with a matched Origin → the echo + Vary + expose list.
    let res = request_bytes(
        &ta,
        "GET",
        &byte_uri(&url),
        &[("origin", "https://app.example")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 200);
    let headers = res.headers().clone();
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        HeaderValue::from_static("https://app.example")
    );
    assert_eq!(
        headers.get("vary").unwrap(),
        HeaderValue::from_static("Origin"),
        "caches must key on Origin (§2.6)"
    );
    assert_eq!(
        headers.get("access-control-expose-headers").unwrap(),
        HeaderValue::from_static("content-disposition, content-length, etag, x-request-id")
    );

    // Foreign origin → no echo, bytes still serve (CORS is browser-side).
    let res = request_bytes(
        &ta,
        "GET",
        &byte_uri(&url),
        &[("origin", "https://evil.example")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 200);
    assert!(res.headers().get("access-control-allow-origin").is_none());

    // No Origin → no echo (server-side Mode A consumers see nothing).
    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 200);
    assert!(res.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn range_requests_serve_206_416_and_full_200_shapes() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let payload: Vec<u8> = (0u8..=99).collect(); // 100 bytes, positions == values
    seed_document(&ta, &app_id, "doc-range", &payload, "range.bin").await;
    let url = signed_get_url(&ta, &secret, "doc-range").await;
    let uri = byte_uri(&url);

    // Single closed range → 206 + Content-Range + the exact slice.
    let res = request_bytes(&ta, "GET", &uri, &[("range", "bytes=10-19")], Vec::new()).await;
    assert_eq!(res.status(), 206);
    let headers = res.headers().clone();
    assert_eq!(body_bytes(res).await, payload[10..20].to_vec());
    assert_eq!(
        headers.get("content-range").unwrap(),
        HeaderValue::from_static("bytes 10-19/100")
    );
    assert_eq!(headers.get("content-length").unwrap(), "10");
    assert_eq!(
        headers.get("accept-ranges").unwrap(),
        HeaderValue::from_static("bytes")
    );

    // Open-ended range.
    let res = request_bytes(&ta, "GET", &uri, &[("range", "bytes=90-")], Vec::new()).await;
    assert_eq!(res.status(), 206);
    let headers = res.headers().clone();
    assert_eq!(body_bytes(res).await, payload[90..].to_vec());
    assert_eq!(
        headers.get("content-range").unwrap(),
        &HeaderValue::from_static("bytes 90-99/100")
    );

    // Suffix range: the last N bytes.
    let res = request_bytes(&ta, "GET", &uri, &[("range", "bytes=-7")], Vec::new()).await;
    assert_eq!(res.status(), 206);
    assert_eq!(body_bytes(res).await, payload[93..].to_vec());

    // End past the object clamps to the last byte.
    let res = request_bytes(&ta, "GET", &uri, &[("range", "bytes=95-500")], Vec::new()).await;
    assert_eq!(res.status(), 206);
    assert_eq!(body_bytes(res).await, payload[95..].to_vec());

    // Unsatisfiable → 416 + `Content-Range: bytes */<size>` (§2.6).
    let res = request_bytes(&ta, "GET", &uri, &[("range", "bytes=100-")], Vec::new()).await;
    assert_eq!(res.status(), 416);
    assert_eq!(
        res.headers().get("content-range").unwrap(),
        &HeaderValue::from_static("bytes */100")
    );

    // Multi-range → the full 200 (§2.6 pins single-range support).
    let res = request_bytes(
        &ta,
        "GET",
        &uri,
        &[("range", "bytes=0-1,10-11")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 200);
    assert_eq!(body_bytes(res).await, payload);

    // Malformed → ignored → the full 200 (RFC 9110 §14.2).
    for bad in ["bytes=abc", "items=0-1", "bytes=20-10", "bytes="] {
        let res = request_bytes(&ta, "GET", &uri, &[("range", bad)], Vec::new()).await;
        assert_eq!(res.status(), 200, "{bad} must be ignored");
        assert_eq!(body_bytes(res).await, payload);
    }
}

#[tokio::test]
async fn etag_and_if_none_match_answer_304() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let payload = b"conditional bytes".to_vec();
    seed_document(&ta, &app_id, "doc-etag", &payload, "c.bin").await;
    let url = signed_get_url(&ta, &secret, "doc-etag").await;
    let uri = byte_uri(&url);
    let etag = format!("\"{}\"", util::sha256_hex(&payload));

    // The strong ETag IS the content digest (§2.6).
    let res = request_bytes(&ta, "GET", &uri, &[], Vec::new()).await;
    assert_eq!(
        res.headers().get("etag").unwrap(),
        &HeaderValue::from_str(&etag).unwrap()
    );

    // If-None-Match with the digest → 304, no body.
    let res = request_bytes(&ta, "GET", &uri, &[("if-none-match", &etag)], Vec::new()).await;
    assert_eq!(res.status(), 304);
    let headers = res.headers().clone();
    assert_eq!(body_bytes(res).await, Vec::<u8>::new());
    assert_eq!(
        headers.get("etag").unwrap(),
        &HeaderValue::from_str(&etag).unwrap()
    );

    // `*` and comma lists match too; the weak form compares by content.
    for candidate in ["*", &format!("W/{etag}"), &format!("{etag}, \"other\"")] {
        let res = request_bytes(
            &ta,
            "GET",
            &uri,
            &[("if-none-match", candidate)],
            Vec::new(),
        )
        .await;
        assert_eq!(res.status(), 304, "{candidate} must match");
    }

    // A different digest → the full 200.
    let res = request_bytes(
        &ta,
        "GET",
        &uri,
        &[("if-none-match", "\"deadbeef\"")],
        Vec::new(),
    )
    .await;
    assert_eq!(res.status(), 200);
    assert_eq!(body_bytes(res).await, payload);

    // HEAD honors the same conditional semantics.
    let res = request_bytes(&ta, "HEAD", &uri, &[("if-none-match", &etag)], Vec::new()).await;
    assert_eq!(res.status(), 304);
    assert_eq!(body_bytes(res).await, Vec::<u8>::new());
}

/// §2.6: non-ASCII download names ride RFC 5987 `filename*=UTF-8''…` with an
/// ASCII fallback; pure-ASCII names keep the plain quoted-string form.
#[tokio::test]
async fn non_ascii_filenames_get_rfc5987_filename_star() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        "doc-rfc5987",
        b"unicode name bytes",
        "ktp-アリ.docx",
    )
    .await;
    let url = signed_get_url(&ta, &secret, "doc-rfc5987").await;

    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 200);
    let disposition = res
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        disposition.starts_with("attachment;"),
        "default disposition is attachment: {disposition}"
    );
    assert!(
        disposition.contains("; filename*=UTF-8''ktp-%E3%82%A2%E3%83%AA.docx"),
        "the RFC 5987 form percent-encodes the UTF-8 name: {disposition}"
    );
    assert!(
        disposition.contains("filename=\"ktp-.docx\""),
        "the ASCII fallback drops the non-ASCII characters: {disposition}"
    );

    // HEAD carries the same disposition.
    let res = request_bytes(&ta, "HEAD", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap(),
        disposition
    );

    // An ASCII name keeps the simple form (no filename* noise).
    seed_document(&ta, &app_id, "doc-ascii-name", b"ascii bytes", "plain.pdf").await;
    let url = signed_get_url(&ta, &secret, "doc-ascii-name").await;
    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(
        res.headers().get("content-disposition").unwrap(),
        HeaderValue::from_static("attachment; filename=\"plain.pdf\"")
    );
}

// ---------------------------------------------------------------------------
// §5.4 runtime at-rest gate (amendment 1 #4): identity-class byte
// operations refuse while the attestation is absent
// ---------------------------------------------------------------------------

use dokumenq::manifest::{DataClass, NewAppCredential};

/// Inserts an identity-class credential directly (registration through the
/// API would refuse without an attestation — the very gate under test).
async fn register_identity_app(ta: &TestApp) -> (String, String) {
    let app_id = format!("app_{}", util::new_ulid());
    let secret = "synthetic-identity-secret-0123456789";
    let secret_hash = util::sha256_hex(secret.as_bytes());
    ta.store
        .insert_app_credential(NewAppCredential {
            app_id: &app_id,
            secret_hash: &secret_hash,
            allowed_origins_json: "[]",
            data_class: DataClass::Identity,
            quota_bytes: None,
            quota_objects: None,
            max_upload_bytes: None,
            gc_grace_days: None,
            created_at: util::unix_now(),
        })
        .await
        .unwrap();
    (app_id, secret.to_string())
}

#[tokio::test]
async fn identity_class_byte_ops_refuse_without_the_at_rest_attestation() {
    let ta = setup().await; // no attestation provisioned
    let (app_id, secret) = register_identity_app(&ta).await;
    seed_document(&ta, &app_id, "doc-identity", b"identity bytes", "ktp.pdf").await;

    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": "doc-identity", "subject": "household:9"}),
    )
    .await;
    assert_eq!(
        res.status(),
        200,
        "authorize still mints (the gate is the byte surface)"
    );
    let url = body_json(res).await["url"].as_str().unwrap().to_string();

    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(
        res.status(),
        503,
        "§5.4: identity byte ops answer 503 without the attestation"
    );
    let body = body_json(res).await;
    assert_eq!(body["error"]["code"], "service_unavailable");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("at-rest attestation"),
        "the §5.4 precise error: {body}"
    );
    // The reject row distinguishes the cause (§5.5).
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'object.get.reject'
         AND result = 'at_rest_unattested'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.0, 1);

    // PUT is equally gated.
    let (put_url, _doc_id) = authorize_put(
        &ta,
        &secret,
        json!({"method": "put", "size": 4, "mime": "application/octet-stream", "subject": "s"}),
    )
    .await;
    let res = request_bytes(
        &ta,
        "PUT",
        &byte_uri(&put_url),
        &[("content-type", "application/octet-stream")],
        b"body".to_vec(),
    )
    .await;
    assert_eq!(res.status(), 503);
}

#[tokio::test]
async fn identity_class_byte_ops_serve_once_the_attestation_is_provisioned() {
    let ta = setup_with_attestation(true).await;
    let (app_id, secret) = register_identity_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        "doc-identity-ok",
        b"identity bytes",
        "ktp.pdf",
    )
    .await;
    let url = signed_get_url(&ta, &secret, "doc-identity-ok").await;

    let res = request_bytes(&ta, "GET", &byte_uri(&url), &[], Vec::new()).await;
    assert_eq!(res.status(), 200, "a provisioned attestation serves");
    assert_eq!(body_bytes(res).await, b"identity bytes".to_vec());
}
