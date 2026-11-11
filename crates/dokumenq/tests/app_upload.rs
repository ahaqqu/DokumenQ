//! End-to-end tests for `PUT /v1/documents` (DESIGN.md §6): the app-token
//! server-side upload — record AND bytes in one flow. Covers the happy
//! round trip, the R3-A1 write-time raw-vs-tag disambiguation (a raw
//! subject that mimics the tag shape), the rejection paths with their §5.5
//! reject rows, the §5.7 per-subject and per-IP rate-limit interactions,
//! and the same-transaction documents+object_refs+audit rule. Synthetic
//! secret material only, generated in this file (§5.9).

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
use dokumenq::manifest::{AuditEntry, NewDocument, Store, SubjectKind};
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey};
use dokumenq::storage::ObjectStore;
use dokumenq::util;

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    signer: Signer,
    objects: ObjectStore,
    data_root: PathBuf,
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

async fn setup() -> TestApp {
    setup_full(1_000, limits(60, 100, 20, 16_384)).await
}

async fn setup_with(rate: RateLimitConfig) -> TestApp {
    setup_full(1_000, rate).await
}

/// Full control over the per-object cap so tests can isolate one bound at a
/// time (e.g. the metadata read bound must not be shadowed by the §5.3
/// Content-Length pre-check).
async fn setup_full(max_upload_bytes_default: u64, rate: RateLimitConfig) -> TestApp {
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
        max_upload_bytes_default,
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
    let objects = ObjectStore::new(&data_root);
    let limiter = Arc::new(RateLimiter::new(config.rate_limits));
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer: signer.clone(),
        admin_token: AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap(),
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

async fn register_app(ta: &TestApp) -> (String, String) {
    let res = ta
        .admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/internal/admin/apps")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// Builds a multipart/form-data body: `(name, value)` metadata fields
/// followed by the optional file part `(name, filename, content_type,
/// bytes)`. Written by hand — a fixed test boundary, no encoder dependency.
const BOUNDARY: &str = "dokumenq-test-boundary-7351029384756";

fn multipart_body(fields: &[(&str, &str)], file: Option<(&str, &str, &str, &[u8])>) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    if let Some((name, filename, content_type, bytes)) = file {
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"{name}\"; \
                 filename=\"{filename}\"\r\ncontent-type: {content_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// PUTs a multipart upload to /v1/documents. `content_length` of None omits
/// the header (the streaming-cap path).
async fn put_multipart(
    ta: &TestApp,
    bearer: Option<&str>,
    fields: &[(&str, &str)],
    file: Option<(&str, &str, &str, &[u8])>,
    content_length: Option<usize>,
) -> Response {
    let body = multipart_body(fields, file);
    // The honest Content-Length is the real body size; `content_length`
    // exists to lie deliberately (the §5.3 pre-check test).
    let content_length = content_length.unwrap_or(body.len());
    let mut builder = Request::builder()
        .method("PUT")
        .uri("/v1/documents")
        .header(
            "content-type",
            format!("multipart/form-data; boundary={BOUNDARY}"),
        );
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder = builder.header("content-length", content_length.to_string());
    ta.app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

/// The standard upload: one subject field + an octet-stream file part.
async fn put_upload(ta: &TestApp, bearer: &str, subject: &str, payload: &[u8]) -> Response {
    put_multipart(
        ta,
        Some(bearer),
        &[("subject", subject)],
        Some(("file", "report.bin", "application/octet-stream", payload)),
        Some(
            multipart_body(
                &[("subject", subject)],
                Some(("file", "report.bin", "application/octet-stream", payload)),
            )
            .len(),
        ),
    )
    .await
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

// ---------------------------------------------------------------------------
// Happy path (§6: record AND bytes in one flow)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn app_upload_round_trip_stores_raw_subject_refs_and_audit() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let payload = b"adapter-path bytes".to_vec();

    let res = put_upload(&ta, &secret, "household:7", &payload).await;
    assert_eq!(res.status(), 201, "upload must complete");
    let created = body_json(res).await;
    let doc_id = created["id"].as_str().unwrap().to_string();
    let expected_sha = util::sha256_hex(&payload);
    // §6: "Returns document metadata" — the GET body's fields.
    assert_eq!(created["sha256"], expected_sha);
    assert_eq!(created["size"], payload.len());
    assert_eq!(created["mime"], "application/octet-stream");
    assert_eq!(created["filename"], "report.bin");
    assert_eq!(created["home_node"], "node-test");

    // §3.1: bytes at the content-addressed path.
    let stored = std::fs::read(ta.objects.object_path(&expected_sha).unwrap()).unwrap();
    assert_eq!(stored, payload);

    // §3.2: documents row — the RAW subject (§3.2/§1) with its kind fixed
    // at write time (R3-A1 adjudication).
    let row = sqlx::query(
        "SELECT app_id, owner_subject, subject_kind, filename, mime, size, sha256, home_node
         FROM documents WHERE id = ?1",
    )
    .bind(&doc_id)
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("app_id"), app_id);
    assert_eq!(row.get::<String, _>("owner_subject"), "household:7");
    assert_eq!(row.get::<String, _>("subject_kind"), "raw");

    // §3.2: object_refs row (refcount by sha).
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE sha256 = ?1")
        .bind(&expected_sha)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 1);

    // §5.5: the same-transaction audit row carries the DERIVED subject_tag,
    // never the raw subject (A1 pattern).
    let audit = sqlx::query(
        "SELECT app_id, subject_tag, document_id, node, ip, result FROM audit_log
         WHERE action = 'document.upload'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(audit.get::<String, _>("app_id"), app_id);
    let expected_tag = ta.signer.subject_tag("household:7");
    assert_eq!(audit.get::<String, _>("subject_tag"), expected_tag);
    assert_ne!(audit.get::<String, _>("subject_tag"), "household:7");
    assert_eq!(audit.get::<String, _>("document_id"), doc_id);
    assert_eq!(audit.get::<String, _>("node"), "node-test");
    assert_eq!(audit.get::<String, _>("ip"), "127.0.0.1");
    assert_eq!(audit.get::<String, _>("result"), "ok");

    // The new document is readable through the CRUD surface it belongs to.
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/documents/{doc_id}"))
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "metadata GET finds the uploaded record");
}

/// THE R3-A1 adjudication test: a raw subject that mimics the subject_tag's
/// exact shape (16 lowercase hex chars) must (a) round-trip as raw in the
/// manifest, (b) stay filterable as that subject, (c) never appear verbatim
/// in an audit subject_tag, and (d) never alias rows stored under that
/// value as a tag.
#[tokio::test]
async fn raw_subject_looking_like_a_tag_round_trips_as_raw() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let mimic = "0123456789abcdef"; // the tag's exact shape: 16 lowercase hex
    let payload = b"mimic bytes".to_vec();

    let res = put_upload(&ta, &secret, mimic, &payload).await;
    assert_eq!(res.status(), 201);
    let doc_id = body_json(res).await["id"].as_str().unwrap().to_string();

    // (a) Stored as RAW — the kind column is the write-time disambiguation;
    // the shape predicate cannot be tricked because nothing shape-guesses.
    let row: (String, String) =
        sqlx::query_as("SELECT owner_subject, subject_kind FROM documents WHERE id = ?1")
            .bind(&doc_id)
            .fetch_one(ta.store.pool())
            .await
            .unwrap();
    assert_eq!(row, (mimic.to_string(), "raw".to_string()));

    // (c) The audit row derives the tag: never the raw value verbatim.
    let audit: String =
        sqlx::query("SELECT subject_tag FROM audit_log WHERE action = 'document.upload'")
            .fetch_one(ta.store.pool())
            .await
            .unwrap()
            .get("subject_tag");
    let derived = ta.signer.subject_tag(mimic);
    assert_eq!(audit, derived, "raw subject is HMAC-derived for audit");
    assert_ne!(audit, mimic, "the raw value never enters the audit row");
    let verbatim: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM audit_log
         WHERE document_id = ?1 AND subject_tag = ?2",
    )
    .bind(&doc_id)
    .bind(mimic)
    .fetch_one(ta.store.pool())
    .await
    .unwrap()
    .get("n");
    assert_eq!(verbatim, 0);

    // (b) Filterable: the app lists by ITS subject and finds the document.
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/documents?subject={mimic}"))
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [doc_id.as_str()]);

    // (d) A byte-path row whose TAG equals the mimic value (seeded the way
    // the signed-PUT path writes rows) does NOT alias: the raw clause only
    // matches kind='raw' rows and the tag clause needs tag(mimic).
    let mut writer = ta.objects.writer(1_000).await.unwrap();
    writer.write(b"tag-shaped sibling").await.unwrap();
    let stored = writer.finish().await.unwrap();
    ta.store
        .record_upload(
            NewDocument {
                id: "doc-tag-sibling",
                app_id: &app_id,
                collection: None,
                owner_subject: mimic,
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "sibling.bin",
                mime: "application/octet-stream",
                size: i64::try_from(stored.size).unwrap(),
                sha256: &stored.sha256,
                home_node: "node-test",
                created_at: 1,
            },
            AuditEntry {
                node: "node-test",
                app_id: Some(&app_id),
                subject_tag: Some(mimic),
                action: "object.put",
                document_id: Some("doc-tag-sibling"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/documents?subject={mimic}"))
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [doc_id.as_str()],
        "the tag-kind sibling (owner_subject == mimic) must not alias the raw subject's results"
    );
}

// ---------------------------------------------------------------------------
// Rejection paths (typed errors + §5.5 reject rows)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn app_upload_requires_a_valid_app_token() {
    let ta = setup().await;
    let (_app_id, _secret) = register_app(&ta).await;
    let payload = b"x";

    // Missing bearer and wrong bearer both answer the typed 401.
    for bearer in [None, Some("no-such-secret")] {
        let res = put_multipart(
            &ta,
            bearer,
            &[("subject", "s")],
            Some(("file", "f.bin", "application/octet-stream", payload)),
            None,
        )
        .await;
        assert_eq!(res.status(), 401);
    }
    // §5.5: the auth-failure reject rows exist (per-endpoint label), before
    // any document work.
    let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'document.upload.reject' AND result = 'unauthorized'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(rows, 2);
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        0,
        "nothing manifested"
    );
}

#[tokio::test]
async fn app_upload_rejects_bad_metadata_with_typed_400s_and_rows() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let payload = b"payload";

    // No subject field at all.
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[],
        Some(("file", "f.bin", "application/octet-stream", payload)),
        None,
    )
    .await;
    assert_eq!(res.status(), 400);

    // Empty / whitespace / oversized / control-bearing subjects.
    for bad_subject in ["", "   ", &"s".repeat(129), "bad\nsubject"] {
        let res = put_multipart(
            &ta,
            Some(&secret),
            &[("subject", bad_subject)],
            Some(("file", "f.bin", "application/octet-stream", payload)),
            None,
        )
        .await;
        assert_eq!(res.status(), 400, "subject {bad_subject:?} must reject");
    }

    // R5-A4(a): the file part FIRST, subject after — the contract pins
    // metadata before the file part, so the store phase starts with an
    // incomplete metadata set and answers the typed 400; the late metadata
    // is never read.
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"file\"; \
             filename=\"f.bin\"\r\ncontent-type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(payload);
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"subject\"\r\n\r\nlate-subject\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/documents")
                .header("authorization", format!("Bearer {secret}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 400, "file-first is a contract violation");
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        0,
        "the late subject is never read, nothing manifests"
    );

    // R5-A4(b): a metadata field over the 4 KiB read bound — rejected
    // during the field walk, before the subject policy even runs. A raised
    // per-object cap keeps the §5.3 CL pre-check out of the way so THIS
    // bound is what answers.
    let ta_big = setup_full(64 * 1024, limits(60, 100, 20, 16_384)).await;
    let (_big_app, big_secret) = register_app(&ta_big).await;
    let res = put_multipart(
        &ta_big,
        Some(&big_secret),
        &[("subject", &"s".repeat(5 * 1024))],
        Some(("file", "f.bin", "application/octet-stream", payload)),
        None,
    )
    .await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "multipart metadata is malformed or oversized",
        "the bounded read fires, not the subject bound"
    );

    // R5-A4(d): a part flood past MAX_PARTS is a typed 400 (R5-A1's
    // part-count bound; the raised cap keeps the CL pre-check out of the
    // way so THIS bound answers).
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for _ in 0..70 {
        fields.push(("filler", "x"));
    }
    let res = put_multipart(
        &ta_big,
        Some(&big_secret),
        &fields,
        Some(("file", "f.bin", "application/octet-stream", payload)),
        None,
    )
    .await;
    assert_eq!(res.status(), 400, "the field walk is part-count bounded");
    assert_eq!(
        body_json(res).await["error"]["message"],
        "too many multipart parts"
    );

    // A collection that violates the canonical-field policy (§5.2).
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s"), ("collection", "has|pipe")],
        Some(("file", "f.bin", "application/octet-stream", payload)),
        None,
    )
    .await;
    assert_eq!(res.status(), 400);

    // A malformed declared digest (§6 `sha256?`).
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s"), ("sha256", "nothex")],
        Some(("file", "f.bin", "application/octet-stream", payload)),
        None,
    )
    .await;
    assert_eq!(res.status(), 400);

    // No file part.
    let res = put_multipart(&ta, Some(&secret), &[("subject", "s")], None, None).await;
    assert_eq!(res.status(), 400);

    // A non-multipart body entirely.
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/documents")
                .header("authorization", format!("Bearer {secret}"))
                .header("content-type", "application/json")
                .header("content-length", "2")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        400,
        "the extractor rejects non-multipart bodies"
    );

    // Not one document survived any of the rejects, and every reject left
    // its best-effort row (§5.5).
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        0
    );
    let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'document.upload.reject' AND result = 'bad_request'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert!(rows >= 9, "each rejected request wrote its row: {rows}");
}

#[tokio::test]
async fn app_upload_rejects_content_violations_with_the_byte_path_errors() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];

    // Declared text/html → not on the §5.3 allowlist, 415 before the body.
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s-html")],
        Some(("file", "f.html", "text/html", b"hello")),
        None,
    )
    .await;
    assert_eq!(res.status(), 415);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "unsupported media type"
    );

    // Declared PNG, text bytes → sniff mismatch, 415, never override (§5.3).
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s-mismatch")],
        Some(("file", "f.png", "image/png", b"hello")),
        None,
    )
    .await;
    assert_eq!(res.status(), 415);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "content does not match the declared type"
    );

    // Declared digest that doesn't match the bytes → 400 (§6 `sha256?`).
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s-sha"), ("sha256", &"a".repeat(64))],
        Some(("file", "f.png", "image/png", PNG)),
        None,
    )
    .await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "content does not match the declared digest"
    );

    // Empty file part → 400.
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s-empty")],
        Some(("file", "f.bin", "application/octet-stream", b"")),
        None,
    )
    .await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "upload body is empty"
    );

    // File part without a content type → 400 (nothing to verify against).
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"subject\"\r\n\r\ns-noct\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(
        format!(
            "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"file\"; filename=\"f.bin\"\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(b"abc\r\n");
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/documents")
                .header("authorization", format!("Bearer {secret}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 400);

    // Every reject is labeled in the audit log; nothing manifested.
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        0
    );
    for expected in [
        "unsupported_media_type",
        "content_mismatch",
        "sha_mismatch",
        "empty_body",
        "missing_content_type",
    ] {
        let n: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM audit_log
             WHERE action = 'document.upload.reject' AND result = ?1",
        )
        .bind(expected)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
        assert_eq!(n, 1, "reject row {expected}");
    }
}

#[tokio::test]
async fn app_upload_enforces_the_cap_before_and_while_streaming() {
    let ta = setup().await; // default cap: 1_000
    let (_app_id, secret) = register_app(&ta).await;

    // Content-Length pre-check: the whole multipart request declares over
    // the cap — rejected before the body is read (§5.3).
    let res = put_multipart(
        &ta,
        Some(&secret),
        &[("subject", "s-cl")],
        Some((
            "file",
            "f.bin",
            "application/octet-stream",
            &vec![b'x'; 1_500],
        )),
        Some(1_001),
    )
    .await;
    assert_eq!(res.status(), 413, "Content-Length pre-check (§5.3)");
    let row = sqlx::query("SELECT result FROM audit_log WHERE action = 'document.upload.reject'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("result"), "too_large");

    // No Content-Length header at all: only the streaming cap catches the
    // oversize file part (§5.3 "again while streaming").
    let body = multipart_body(
        &[("subject", "s-stream")],
        Some((
            "file",
            "f.bin",
            "application/octet-stream",
            &vec![b'y'; 1_500],
        )),
    );
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/documents")
                .header("authorization", format!("Bearer {secret}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                // Deliberately NO content-length header.
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 413);
    // No manifest row, no leftover temp files.
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        0
    );
    let leftovers: Vec<_> = std::fs::read_dir(ta.data_root.join("data").join("tmp"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(leftovers.is_empty(), "temp files must be cleaned up");

    // Within the cap (the multipart overhead counts against the
    // conservative pre-check): the honest upload still succeeds.
    let res = put_upload(&ta, &secret, "s-ok", &vec![b'z'; 500]).await;
    assert_eq!(res.status(), 201);
}

/// R5-A4(c): unknown fields are drained (bounded) and ignored — an upload
/// with unknown fields before the metadata still succeeds, pinning the
/// drain-and-ignore contract.
#[tokio::test]
async fn app_upload_drains_unknown_fields() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let payload = b"drained bytes".to_vec();

    let res = put_multipart(
        &ta,
        Some(&secret),
        &[
            ("client-version", "1.0"),
            ("subject", "household:1"),
            ("note", "ignored too"),
        ],
        Some(("file", "f.bin", "application/octet-stream", &payload)),
        None,
    )
    .await;
    assert_eq!(res.status(), 201, "unknown fields must not reject");
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        1
    );
}

/// R5-A2: ONE subject normalization across the three surfaces — the upload
/// stores the trimmed value, authorize derives the byte-path tag from the
/// trimmed value, and the list filter trims before matching, so one
/// app-supplied string is one subject everywhere (a padded list query finds
/// the document instead of silently matching nothing).
#[tokio::test]
async fn subject_normalization_is_shared_across_surfaces() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;
    let payload = b"padded subject bytes".to_vec();

    // Upload with a padded subject: the trimmed value is what is stored
    // (kind 'raw') and what the tag is derived from.
    let res = put_upload(&ta, &secret, "  household:5  ", &payload).await;
    assert_eq!(res.status(), 201);
    let doc_id = body_json(res).await["id"].as_str().unwrap().to_string();
    let row: (String, String) =
        sqlx::query_as("SELECT owner_subject, subject_kind FROM documents WHERE id = ?1")
            .bind(&doc_id)
            .fetch_one(ta.store.pool())
            .await
            .unwrap();
    assert_eq!(row, ("household:5".to_string(), "raw".to_string()));
    let audit: String =
        sqlx::query("SELECT subject_tag FROM audit_log WHERE action = 'document.upload'")
            .fetch_one(ta.store.pool())
            .await
            .unwrap()
            .get("subject_tag");
    assert_eq!(audit, ta.signer.subject_tag("household:5"));

    // A padded list query finds the document (the filter trims, R3-B3
    // style); so does the bare one.
    for query in [
        "/v1/documents?subject=household%3A5",
        "/v1/documents?subject=%20household%3A5%20",
    ] {
        let res = ta
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(query)
                    .header("authorization", format!("Bearer {secret}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        let body = body_json(res).await;
        let ids: Vec<&str> = body["documents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [doc_id.as_str()], "query {query}");
    }

    // Authorize derives the SAME tag for a padded subject (the byte path
    // stores tag(trimmed) at PUT completion, so both write paths agree).
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/authorize")
                .header("authorization", format!("Bearer {secret}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "get",
                        "doc_id": &doc_id,
                        "subject": "  household:5  "
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "padded subject authorizes");
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let tag_param = url
        .split("u=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        tag_param,
        ta.signer.subject_tag("household:5"),
        "the minted tag comes from the trimmed subject"
    );

    // Control characters are a client error on BOTH write paths now.
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/authorize")
                .header("authorization", format!("Bearer {secret}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"method": "get", "doc_id": &doc_id, "subject": "bad\nsubject"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        400,
        "authorize applies the same subject policy"
    );
}

// ---------------------------------------------------------------------------
// §5.7 rate-limit interaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn app_upload_shares_the_per_subject_bucket_with_the_byte_path() {
    // upload_subject_per_min = 1: the FIRST upload for a subject consumes
    // the bucket; the second — regardless of the path — answers 429.
    let ta = setup_with(limits(60, 100, 1, 16_384)).await;
    let (_app_id, secret) = register_app(&ta).await;

    let first = put_upload(&ta, &secret, "household:1", b"first").await;
    assert_eq!(first.status(), 201, "the first upload draws the token");
    let ok_audits = ta
        .store
        .audit_action_count("document.upload")
        .await
        .unwrap();

    let second = put_upload(&ta, &secret, "household:1", b"second").await;
    assert_eq!(second.status(), 429, "the same subject is out of budget");
    assert!(
        second.headers().get("retry-after").is_some(),
        "typed 429 carries Retry-After (§5.7)"
    );
    // R2-A4: a rate-limited request writes NO audit row.
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        ok_audits,
        "no success row for the throttled upload"
    );

    // The byte path draws the SAME per-subject budget (§5.7 keyed on the
    // subject, not the surface): a signed PUT for this subject is also
    // throttled.
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/authorize")
                .header("authorization", format!("Bearer {secret}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "put",
                        "size": 4,
                        "mime": "application/octet-stream",
                        "subject": "household:1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "authorize itself is not subject-limited");
    let url = body_json(res).await["url"].as_str().unwrap().to_string();
    let uri = format!("/v1/o/{}", url.split_once("/v1/o/").unwrap().1);
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .header("content-type", "application/octet-stream")
                .body(Body::from(b"bytes".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        429,
        "the signed-PUT path shares the per-subject upload budget"
    );
}

/// R5-A3: the per-subject upload budget is scoped by app — the same
/// subject string in another app draws its OWN bucket (subjects are
/// app-owned opaque strings, §1), so one tenant can never throttle
/// another through a guessable identifier. The cross-path unification of
/// the budget (signed PUT + app-token upload) is preserved within an app.
#[tokio::test]
async fn per_subject_budget_is_app_scoped() {
    let ta = setup_with(limits(60, 100, 1, 16_384)).await; // 1 upload/min per (app, subject)
    let (_app_a, secret_a) = register_app(&ta).await;
    let (_app_b, secret_b) = register_app(&ta).await;

    let first = put_upload(&ta, &secret_a, "shared:1", b"app a").await;
    assert_eq!(first.status(), 201, "app A draws its (app, subject) token");

    let second_a = put_upload(&ta, &secret_a, "shared:1", b"app a again").await;
    assert_eq!(second_a.status(), 429, "app A's budget is spent");

    let from_b = put_upload(&ta, &secret_b, "shared:1", b"app b").await;
    assert_eq!(
        from_b.status(),
        201,
        "app B's same-string subject has its own bucket (no cross-tenant interference)"
    );
}

#[tokio::test]
async fn app_upload_is_per_ip_throttled_before_authentication() {
    // ip_per_min = 1 on the /v1/documents surface: the second request from
    // the same peer is throttled before the bearer is even examined (the
    // R2-A4 gate the other /v1/documents endpoints run through).
    let ta = setup_with(limits(60, 1, 20, 16_384)).await;
    let (_app_id, secret) = register_app(&ta).await;

    let first = put_upload(&ta, &secret, "s", b"one").await;
    assert_eq!(first.status(), 201);
    let second = put_multipart(
        &ta,
        Some("not-even-a-real-token"),
        &[("subject", "s")],
        Some(("file", "f.bin", "application/octet-stream", b"two")),
        None,
    )
    .await;
    assert_eq!(
        second.status(),
        429,
        "the per-IP gate runs before authentication (§5.7)"
    );
    // No additional audit rows from the throttled request (R2-A4).
    let auth_rejects: i64 =
        sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE result = 'unauthorized'")
            .fetch_one(ta.store.pool())
            .await
            .unwrap()
            .get("n");
    assert_eq!(
        auth_rejects, 0,
        "a throttled request never reaches the auth gate, writes no reject row"
    );
}

/// THE R5-A1 pin: a request with NO Content-Length streaming past the
/// whole-request ceiling (per-object cap + metadata slack) is cut off by
/// the parser's whole-stream limit — the metadata region cannot buffer
/// unbounded bytes while awaiting a boundary, and the answer is the same
/// typed 413 + §5.5 row as every other over-cap upload.
#[tokio::test]
async fn headerless_stream_is_capped_by_the_whole_request_limit() {
    let ta = setup().await; // cap 1_000, whole-request ceiling 1_000 + 1 MiB
    let (_app_id, secret) = register_app(&ta).await;

    // Metadata region only (no file part): the stream exceeds the ceiling
    // before any part completes — the parser cuts it off mid-flight.
    let flood = vec![b'x'; 1_000 + 1024 * 1024 + 1];
    let mut body = Vec::new();
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"subject\"\r\n\r\nhousehold:1\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(&flood);
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/documents")
                .header("authorization", format!("Bearer {secret}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={BOUNDARY}"),
                )
                // Deliberately NO content-length header: the CL pre-check
                // cannot judge this request (R5-A1's exact scenario).
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), 413, "the whole-request ceiling fires");
    assert_eq!(
        body_json(res).await["error"]["message"],
        "size exceeds the upload cap"
    );
    let row = sqlx::query("SELECT result FROM audit_log WHERE action = 'document.upload.reject'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("result"), "too_large");
    assert_eq!(
        ta.store
            .audit_action_count("document.upload")
            .await
            .unwrap(),
        0,
        "nothing manifested"
    );
}

#[tokio::test]
async fn app_upload_fails_closed_when_the_manifest_write_fails() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;

    // Break the manifest behind the service's back (pool test seam): the
    // record_upload transaction must roll back — no documents row, no
    // object_refs row, no audit row (§5.5 fail-closed, the byte path's
    // rule).
    sqlx::query("DROP TABLE object_refs")
        .execute(ta.store.pool())
        .await
        .unwrap();
    let res = put_upload(&ta, &secret, "household:1", b"payload").await;
    assert_eq!(res.status(), 500, "the failure is a server fault");
    let docs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM documents")
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(docs, 0, "the transaction rolled back — no half-upload");
    let uploads: i64 =
        sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'document.upload'")
            .fetch_one(ta.store.pool())
            .await
            .unwrap()
            .get("n");
    assert_eq!(uploads, 0, "no audit row without its document either");
}
