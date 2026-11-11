//! End-to-end documents-CRUD tests over the §6 app-token surface: list,
//! get metadata, soft delete — app-scoped visibility, the uniform
//! no-existence-leak 404, fail-closed audit rows, and the interlocks with
//! the byte path (replay conflict, signed GET after delete). Synthetic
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
use dokumenq::signing::{Method, Signer, SigningKey, UrlToken};
use dokumenq::storage::ObjectStore;
use dokumenq::util;

/// The one response every no-existence-leak rejection must produce — byte
/// path and documents CRUD alike (R-A2, §2.3, §6).
const UNIFORM_404_BODY: &[u8] = br#"{"error":{"code":"not_found","message":"document not found"}}"#;

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    signer: Signer,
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
    let objects = ObjectStore::new(&data_root);
    let limiter = Arc::new(RateLimiter::new(config.rate_limits));
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer: signer.clone(),
        admin_token: AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap(),
        objects,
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
        _dir: dir,
    }
}

/// The §2.5.2 listener split: internal/admin paths live on the admin
/// listener router, everything else on the public one.
fn router_for(ta: &TestApp, uri: &str) -> Router {
    if uri.starts_with("/v1/internal") {
        ta.admin.clone()
    } else {
        ta.app.clone()
    }
}

async fn request(ta: &TestApp, method: &str, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router_for(ta, uri)
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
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

async fn put_bytes(ta: &TestApp, uri: &str, content_type: &str, payload: Vec<u8>) -> Response {
    ta.app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .header("content-type", content_type)
                .header("content-length", payload.len().to_string())
                .body(Body::from(payload))
                .unwrap(),
        )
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

async fn register_app(ta: &TestApp) -> (String, String) {
    let res = post_json(ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), &json!({})).await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// Test seam: seeds a document through the sanctioned store path (§3.2).
/// `subject` lands in `owner_subject` exactly as the byte path would store
/// its subject_tag (§2.4).
struct SeedDoc<'a> {
    id: &'a str,
    subject: &'a str,
    /// Which shape `owner_subject` carries (R3-A1 write-time
    /// disambiguation): SubjectTag mirrors the byte path, Raw mirrors the
    /// app-token upload.
    kind: SubjectKind,
    collection: Option<&'a str>,
    created_at: i64,
    filename: &'a str,
}

async fn seed_document(ta: &TestApp, app_id: &str, s: SeedDoc<'_>) {
    ta.store
        .record_upload(
            NewDocument {
                id: s.id,
                app_id,
                collection: s.collection,
                owner_subject: s.subject,
                owner_subject_kind: s.kind,
                filename: s.filename,
                mime: "application/pdf",
                size: 7,
                sha256: &util::sha256_hex(s.id.as_bytes()),
                home_node: "node-test",
                created_at: s.created_at,
            },
            AuditEntry {
                node: "node-test",
                app_id: Some(app_id),
                subject_tag: Some(s.subject),
                action: "object.put",
                document_id: Some(s.id),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// Authentication (§2.3, §6)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn crud_requires_a_valid_app_token() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-auth",
            subject: "tag1",
            kind: SubjectKind::SubjectTag,
            collection: Some("vault"),
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;

    for bearer in [None, Some("no-such-secret")] {
        let res = request(&ta, "GET", "/v1/documents/doc-auth", bearer).await;
        assert_eq!(res.status(), 401);
        let res = request(&ta, "GET", "/v1/documents", bearer).await;
        assert_eq!(res.status(), 401);
        let res = request(&ta, "DELETE", "/v1/documents/doc-auth", bearer).await;
        assert_eq!(res.status(), 401);
    }
    // §5.5: failed validations are audited — per-endpoint reject rows,
    // before any document lookup happened.
    assert_eq!(
        ta.store
            .audit_action_count("document.get.reject")
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        ta.store
            .audit_action_count("document.list.reject")
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        ta.store
            .audit_action_count("document.delete.reject")
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        ta.store.audit_action_count("document.get").await.unwrap(),
        0,
        "no success rows for rejected requests"
    );
}

// ---------------------------------------------------------------------------
// GET /v1/documents/{id} (§6)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_metadata_returns_the_design_fields() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    // Byte-path rows store the subject_tag in owner_subject (§2.4); seed
    // exactly that shape.
    let tag = ta.signer.subject_tag("household:1");
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-meta",
            subject: &tag,
            kind: SubjectKind::SubjectTag,
            collection: Some("vault"),
            created_at: 1_234,
            filename: "report.pdf",
        },
    )
    .await;

    let res = request(&ta, "GET", "/v1/documents/doc-meta", Some(&secret)).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["id"], "doc-meta");
    assert_eq!(body["collection"], "vault");
    assert_eq!(body["filename"], "report.pdf");
    assert_eq!(body["mime"], "application/pdf");
    assert_eq!(body["size"], 7);
    assert_eq!(body["sha256"], util::sha256_hex(b"doc-meta"));
    assert_eq!(body["home_node"], "node-test");
    assert_eq!(body["created_at"], 1_234);
    // The raw subject stays out of API responses; the app filters by it
    // instead (§2.3/§3.2).
    assert!(body.get("owner_subject").is_none());

    assert_eq!(
        ta.store.audit_action_count("document.get").await.unwrap(),
        1
    );
    // The success row correlates by subject_tag, never the raw subject
    // (§5.5, A1 pattern) — the byte-path owner value IS the tag and passes
    // through verbatim.
    let row =
        sqlx::query("SELECT subject_tag, result FROM audit_log WHERE action = 'document.get'")
            .fetch_one(ta.store.pool())
            .await
            .unwrap();
    let row_tag: Option<String> = row.get("subject_tag");
    assert_eq!(row_tag.as_deref(), Some(tag.as_str()));
    assert_eq!(row.get::<String, _>("result"), "ok");
}

#[tokio::test]
async fn get_metadata_404s_uniformly_across_failure_classes() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-mine",
            subject: "tag1",
            kind: SubjectKind::SubjectTag,
            collection: None,
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;
    let (_other_id, other_secret) = register_app(&ta).await;

    for (name, bearer, uri) in [
        (
            "unknown id",
            Some(secret.as_str()),
            "/v1/documents/doc-nope",
        ),
        (
            "foreign app",
            Some(other_secret.as_str()),
            "/v1/documents/doc-mine",
        ),
        (
            "soft-deleted",
            Some(secret.as_str()),
            "/v1/documents/doc-mine",
        ),
    ] {
        if name == "soft-deleted" {
            let res = request(&ta, "DELETE", "/v1/documents/doc-mine", Some(&secret)).await;
            assert_eq!(res.status(), 200);
        }
        let res = request(&ta, "GET", uri, bearer).await;
        assert_eq!(res.status(), 404, "{name}");
        assert_eq!(
            body_bytes(res).await,
            UNIFORM_404_BODY,
            "{name} must answer the exact uniform body"
        );
    }
    // Reject rows are audited with the distinguishing label only (§5.5).
    assert_eq!(
        ta.store
            .audit_action_count("document.get.reject")
            .await
            .unwrap(),
        3
    );
}

#[tokio::test]
async fn get_fails_closed_when_the_audit_write_fails() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-x",
            subject: "tag1",
            kind: SubjectKind::SubjectTag,
            collection: None,
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;
    sqlx::query("DROP TABLE audit_log")
        .execute(ta.store.pool())
        .await
        .unwrap();

    // §5.5 fail-closed: an unaudited disclosure must not return metadata.
    let res = request(&ta, "GET", "/v1/documents/doc-x", Some(&secret)).await;
    assert_eq!(res.status(), 503);
    assert!(
        body_json(res).await.get("id").is_none(),
        "no metadata escapes"
    );
}

// ---------------------------------------------------------------------------
// DELETE /v1/documents/{id} (§6, §3.2, §9 Q6)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn delete_is_soft_and_the_document_disappears_everywhere() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-gone",
            subject: "tag1",
            kind: SubjectKind::SubjectTag,
            collection: Some("vault"),
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-stays",
            subject: "tag1",
            kind: SubjectKind::SubjectTag,
            collection: Some("vault"),
            created_at: 200,
            filename: "f.pdf",
        },
    )
    .await;

    let res = request(&ta, "DELETE", "/v1/documents/doc-gone", Some(&secret)).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["id"], "doc-gone");
    let deleted_at = body["deleted_at"].as_i64().expect("deleted_at set");
    assert!(deleted_at > 0);

    // Every later read treats the document as nonexistent (§6).
    let res = request(&ta, "GET", "/v1/documents/doc-gone", Some(&secret)).await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);
    let res = request(&ta, "GET", "/v1/documents", Some(&secret)).await;
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["doc-stays"], "list excludes the soft-deleted doc");

    // DELETE again → the same uniform 404, never a "was deleted" body.
    let res = request(&ta, "DELETE", "/v1/documents/doc-gone", Some(&secret)).await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);
    // Foreign app's DELETE → the same uniform 404 (§2.3).
    let (_other_id, other_secret) = register_app(&ta).await;
    let res = request(
        &ta,
        "DELETE",
        "/v1/documents/doc-stays",
        Some(&other_secret),
    )
    .await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);

    // §6: the success audit row was written (same transaction — store
    // test); the rejects have their own rows (§5.5).
    assert_eq!(
        ta.store
            .audit_action_count("document.delete")
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        ta.store
            .audit_action_count("document.delete.reject")
            .await
            .unwrap(),
        2
    );
    // §3.2 refcount accounting: the soft-deleted doc keeps its object_refs
    // row — bytes stay protected through the §9 Q6 grace window.
    let refs: i64 =
        sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE document_id = 'doc-gone'")
            .fetch_one(ta.store.pool())
            .await
            .unwrap()
            .get("n");
    assert_eq!(refs, 1, "object_refs survive soft delete");
}

#[tokio::test]
async fn delete_audit_row_carries_the_subject_tag_not_the_raw_subject() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    // Seed a RAW owner_subject (kind 'raw', the app-token upload shape):
    // the derivation must HMAC it, never copy it (§5.5, A1 pattern; the
    // kind column makes the shape exact, R3-A1).
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-d",
            subject: "household:1",
            kind: SubjectKind::Raw,
            collection: None,
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;

    let res = request(&ta, "DELETE", "/v1/documents/doc-d", Some(&secret)).await;
    assert_eq!(res.status(), 200);
    let row = sqlx::query("SELECT subject_tag FROM audit_log WHERE action = 'document.delete'")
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
async fn delete_fails_closed_when_the_audit_write_fails() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-y",
            subject: "tag1",
            kind: SubjectKind::SubjectTag,
            collection: None,
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;
    sqlx::query("DROP TABLE audit_log")
        .execute(ta.store.pool())
        .await
        .unwrap();

    // §6 pins the audit row into the delete transaction: the failed INSERT
    // rolls the delete back — the document stays live, never unaudited.
    let res = request(&ta, "DELETE", "/v1/documents/doc-y", Some(&secret)).await;
    assert_eq!(res.status(), 500);
    assert!(
        ta.store
            .find_live_document_record(&app_id, "doc-y")
            .await
            .unwrap()
            .is_some(),
        "the delete must roll back with its audit row"
    );
}

// ---------------------------------------------------------------------------
// GET /v1/documents (§6 list)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_is_app_scoped_paginates_and_filters() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    for (id, subject, collection, created_at) in [
        ("doc-a", "tag1", Some("vault"), 100),
        ("doc-b", "tag2", Some("vault"), 200),
        ("doc-c", "tag1", Some("notes"), 300),
        ("doc-d", "tag2", None::<&str>, 400),
    ] {
        seed_document(
            &ta,
            &app_id,
            SeedDoc {
                id,
                subject,
                kind: SubjectKind::SubjectTag,
                collection,
                created_at,
                filename: "f.pdf",
            },
        )
        .await;
    }
    let (_foreign, foreign_secret) = register_app(&ta).await;

    // Foreign app sees nothing (§2.3).
    let res = request(&ta, "GET", "/v1/documents", Some(&foreign_secret)).await;
    assert_eq!(res.status(), 200);
    assert!(
        body_json(res).await["documents"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Full page: oldest first (§6 does not pin an order; the cursor relies
    // on this documented one).
    let res = request(&ta, "GET", "/v1/documents", Some(&secret)).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["doc-a", "doc-b", "doc-c", "doc-d"]);
    assert!(
        body["next_cursor"].is_null(),
        "exhausted page has no cursor"
    );

    // Filters (§6): collection, subject (raw subject, resolved server-side),
    // since.
    let res = request(&ta, "GET", "/v1/documents?collection=vault", Some(&secret)).await;
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["doc-a", "doc-b"]);

    // R3-B3: a padded collection matches — authorize trims before storing,
    // so the filter trims before matching (no silent empty page).
    let res = request(
        &ta,
        "GET",
        "/v1/documents?collection=%20vault%20",
        Some(&secret),
    )
    .await;
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["doc-a", "doc-b"],
        "padded filter trims like authorize"
    );

    // §6 `subject` filter, kind-exact (R3-A1 write-time adjudication): the
    // app filters by ITS subject; the server matches that subject's raw
    // rows (kind 'raw') AND its byte-path rows via the derived tag (kind
    // 'subject_tag'). Seed both shapes for one subject.
    let subject = "household:9";
    let tag = ta.signer.subject_tag(subject);
    ta.store
        .record_upload(
            NewDocument {
                id: "doc-tag",
                app_id: &app_id,
                collection: None,
                owner_subject: &tag,
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "f.pdf",
                mime: "application/pdf",
                size: 7,
                sha256: &util::sha256_hex(b"doc-tag"),
                home_node: "node-test",
                created_at: 500,
            },
            AuditEntry {
                node: "node-test",
                app_id: Some(&app_id),
                subject_tag: Some(&tag),
                action: "object.put",
                document_id: Some("doc-tag"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-raw",
            subject,
            kind: SubjectKind::Raw,
            collection: None,
            created_at: 600,
            filename: "f.pdf",
        },
    )
    .await;
    let res = request(
        &ta,
        "GET",
        "/v1/documents?subject=household%3A9",
        Some(&secret),
    )
    .await;
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["doc-tag", "doc-raw"],
        "one subject, found across both stored shapes"
    );

    // The either-shape IN match is gone: a subject value that only equals
    // another row's stored tag value does not alias it — the filter matches
    // the subject's own raw rows and its own tag rows only.
    let res = request(&ta, "GET", "/v1/documents?subject=tag1", Some(&secret)).await;
    let body = body_json(res).await;
    assert!(
        body["documents"].as_array().unwrap().is_empty(),
        "a subject value never aliases rows stored under a different subject's tag"
    );

    let res = request(&ta, "GET", "/v1/documents?since=200", Some(&secret)).await;
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["doc-b", "doc-c", "doc-d", "doc-tag", "doc-raw"]);

    // Cursor pagination: walk with limit=2, no duplicates, ends exhausted.
    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let uri = match &cursor {
            None => "/v1/documents?limit=2".to_string(),
            Some(c) => format!("/v1/documents?limit=2&cursor={c}"),
        };
        let res = request(&ta, "GET", &uri, Some(&secret)).await;
        assert_eq!(res.status(), 200);
        let body = body_json(res).await;
        for d in body["documents"].as_array().unwrap() {
            seen.push(d["id"].as_str().unwrap().to_string());
        }
        match body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    assert_eq!(
        seen,
        ["doc-a", "doc-b", "doc-c", "doc-d", "doc-tag", "doc-raw"]
    );
}

/// R3-A2: the cursor is position-only — replaying app A's cursor with app
/// B's credential must still answer app B's scope (§2.3 no-existence-leak),
/// never app A's rows. Pins the PR-body claim that cross-app cursor reuse
/// leaks nothing.
#[tokio::test]
async fn cross_app_cursor_replay_stays_app_scoped() {
    let ta = setup().await;
    let (app_a, secret_a) = register_app(&ta).await;
    let (app_b, secret_b) = register_app(&ta).await;

    // App A: three docs, so a limit=1 page leaves a cursor behind.
    for (id, created_at) in [("a-1", 100), ("a-2", 200), ("a-3", 300)] {
        seed_document(
            &ta,
            &app_a,
            SeedDoc {
                id,
                subject: "tag-a",
                kind: SubjectKind::SubjectTag,
                collection: None,
                created_at,
                filename: "a.pdf",
            },
        )
        .await;
    }
    // App B: one doc positioned after A's first keyset position.
    seed_document(
        &ta,
        &app_b,
        SeedDoc {
            id: "b-1",
            subject: "tag-b",
            kind: SubjectKind::SubjectTag,
            collection: None,
            created_at: 150,
            filename: "b.pdf",
        },
    )
    .await;

    // App A walks one row and holds a cursor for position (100, "a-1").
    let res = request(&ta, "GET", "/v1/documents?limit=1", Some(&secret_a)).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["documents"][0]["id"], "a-1");
    let cursor = body["next_cursor"]
        .as_str()
        .expect("page 1 leaves a cursor");

    // App B replays A's cursor with its own credential.
    let res = request(
        &ta,
        "GET",
        &format!("/v1/documents?limit=10&cursor={cursor}"),
        Some(&secret_b),
    )
    .await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["b-1"], "only app B's rows, never app A's");
}

#[tokio::test]
async fn list_subject_filter_matches_byte_path_subject_tags() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    // Simulate a byte-path upload: owner_subject holds the subject_tag
    // derived from the raw subject the app sent at authorize (§2.4).
    let tag = ta.signer.subject_tag("household:1");
    seed_document(
        &ta,
        &app_id,
        SeedDoc {
            id: "doc-tagged",
            subject: &tag,
            kind: SubjectKind::SubjectTag,
            collection: None,
            created_at: 100,
            filename: "f.pdf",
        },
    )
    .await;

    // The app filters by the RAW subject it owns; the server derives the
    // tag and matches (§6 list `subject` filter).
    let res = request(
        &ta,
        "GET",
        "/v1/documents?subject=household%3A1",
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["doc-tagged"]);

    // The list audit row correlates the filtered subject by tag (§5.5).
    let row = sqlx::query("SELECT subject_tag FROM audit_log WHERE action = 'document.list'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    let row_tag: Option<String> = row.get("subject_tag");
    assert_eq!(row_tag.as_deref(), Some(tag.as_str()));
}

#[tokio::test]
async fn list_rejects_invalid_query_parameters() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;

    for uri in [
        "/v1/documents?limit=0",
        "/v1/documents?limit=201",
        "/v1/documents?limit=abc",
        "/v1/documents?since=-5",
        "/v1/documents?cursor=%21%21%21",
        "/v1/documents?collection=has%7Cpipe",
        "/v1/documents?subject=",
    ] {
        let res = request(&ta, "GET", uri, Some(&secret)).await;
        assert_eq!(res.status(), 400, "{uri}");
    }
    // §5.5: each failed validation carries a best-effort reject row; no
    // success rows exist.
    assert_eq!(
        ta.store
            .audit_action_count("document.list.reject")
            .await
            .unwrap(),
        7
    );
    assert_eq!(
        ta.store.audit_action_count("document.list").await.unwrap(),
        0
    );
}

// ---------------------------------------------------------------------------
// Interlocks with the byte path (§6, R2-A1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signed_put_replay_after_delete_stays_a_typed_conflict() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;

    let intent = json!({
        "method": "put",
        "size": 5,
        "mime": "text/plain",
        "subject": "household:1",
    });
    let res = post_json(&ta, "/v1/authorize", Some(&secret), &intent).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let url = body["url"].as_str().unwrap().to_string();
    let doc_id = body["doc_id"].as_str().unwrap().to_string();
    let byte_uri = url
        .split_once("/v1/o/")
        .map(|(_, rest)| format!("/v1/o/{rest}"))
        .unwrap();

    let res = put_bytes(&ta, &byte_uri, "text/plain", b"bytes".to_vec()).await;
    assert_eq!(res.status(), 201);

    // Mint a GET URL while the document is still live.
    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": doc_id, "subject": "household:1"}),
    )
    .await;
    assert_eq!(res.status(), 200);
    let get_url = body_json(res).await["url"].as_str().unwrap().to_string();

    // Soft delete through the CRUD surface.
    let res = request(
        &ta,
        "DELETE",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);

    // The replayed PUT URL stays a typed 409 — the doc_id remains taken
    // (R2-A1); it is NOT the uniform 404.
    let res = put_bytes(&ta, &byte_uri, "text/plain", b"bytes".to_vec()).await;
    assert_eq!(res.status(), 409);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "document already exists"
    );

    // A GET URL minted before the delete answers the uniform 404 (§6)...
    let get_uri = get_url
        .split_once("/v1/o/")
        .map(|(_, rest)| format!("/v1/o/{rest}"))
        .unwrap();
    let res = request(&ta, "GET", &get_uri, None).await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);

    // ...and a FRESH authorize for the deleted id is already a 404 at the
    // manifest lookup (§2.4 locates the object at authorize).
    let res = post_json(
        &ta,
        "/v1/authorize",
        Some(&secret),
        &json!({"method": "get", "doc_id": doc_id, "subject": "household:1"}),
    )
    .await;
    assert_eq!(res.status(), 404);
}

/// R4-A3: a percent-encoded segment that is not valid UTF-8 fails Path
/// decoding — a client error, answered with the typed 400 exactly as the
/// pre-extractor handlers answered it (never a 500), with no state touched
/// and no reject row written.
#[tokio::test]
async fn undecodable_path_segments_answer_a_typed_400() {
    let ta = setup().await;

    let res = request(&ta, "GET", "/v1/documents/%FF", None).await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "invalid path parameter"
    );

    // Same shape with a valid bearer: still the client error (the segment
    // fails before authentication), still no rows on either action label.
    let (_app_id, secret) = register_app(&ta).await;
    let res = request(&ta, "GET", "/v1/documents/%FF", Some(&secret)).await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        body_json(res).await["error"]["message"],
        "invalid path parameter"
    );

    assert_eq!(
        ta.store
            .audit_action_count("document.get.reject")
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        ta.store.audit_action_count("document.get").await.unwrap(),
        0
    );
}

#[tokio::test]
async fn crud_route_shapes_answer_the_uniform_404() {
    let ta = setup().await;
    let (_app_id, secret) = register_app(&ta).await;

    // Wrong method, extra segments, trailing slash — every non-routed shape
    // answers the same body (R2-A3 style), regardless of auth.
    for uri in ["/v1/documents/doc-x/extra", "/v1/documents/"] {
        let res = request(&ta, "GET", uri, Some(&secret)).await;
        assert_eq!(res.status(), 404, "{uri}");
        assert_eq!(body_bytes(res).await, UNIFORM_404_BODY, "{uri}");
    }
    let res = post_json(&ta, "/v1/documents/doc-x", Some(&secret), &json!({})).await;
    assert_eq!(res.status(), 404, "POST on a doc_id path is not a route");
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);

    // The bare list route still authenticates: unauthenticated → 401, not
    // 404 (a typed rejection before any lookup, §2.3).
    let res = request(&ta, "GET", "/v1/documents", None).await;
    assert_eq!(res.status(), 401);
}

/// The token parse round trip guards the byte-path interlock test above.
#[test]
fn minted_urls_parse_for_interlock_assertions() {
    let signer = Signer::new(
        SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
        None,
        SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
        "node-test".into(),
        "https://dokumenq.ahaqqu.com".into(),
        300,
    );
    let minted = signer
        .mint(
            dokumenq::signing::MintRequest {
                method: Method::Get,
                doc_id: "doc",
                app_id: "app",
                subject: "s",
                ttl_secs: None,
                jti: None,
                collection: None,
                sha256: None,
                size: None,
                mime: None,
                disposition: dokumenq::signing::Disposition::Attachment,
            },
            1_800_000_000,
        )
        .unwrap();
    let (path, query) = minted.url.split_once('?').unwrap();
    let token = UrlToken::parse(path.rsplit('/').next().unwrap(), query).unwrap();
    assert_eq!(token.method, Method::Get);
}
