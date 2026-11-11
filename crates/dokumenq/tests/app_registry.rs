//! App registration and lifecycle over the §6 admin surface (§2.3, §2.6,
//! §5.4): the credential-plus-policy shape (`allowed_origins`, `data_class`,
//! quotas), the §5.4 identity-class at-rest gate, listing, and revocation.
//! Synthetic tokens only, generated in this file (§5.9).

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
use tower::ServiceExt;

use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::Store;
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey, TTL_MAX_HARD_CAP_SECS};
use dokumenq::storage::ObjectStore;

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    _dir: tempfile::TempDir,
}

async fn setup() -> TestApp {
    setup_with_attestation(None).await
}

/// `attestation: Some(true)` provisions a readable attestation file (the
/// §5.4 gate passes); `Some(false)` points the config at a missing path.
async fn setup_with_attestation(attestation: Option<bool>) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let data_root: PathBuf = dir.path().join("root");
    let attestation_path = attestation.map(|provisioned| {
        let path = dir.path().join("luks.attest");
        if provisioned {
            std::fs::write(&path, b"attested").unwrap();
        }
        path
    });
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
        max_upload_bytes_default: 1_000,
        max_upload_bytes_ceiling: 100 * 1024 * 1024,
        disk_watermark_pct: 90,
        at_rest_attestation_file: attestation_path,
        signing_key_previous_file: None,
        subject_tag_key_file: None,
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
        store: store.clone(),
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
    let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();
    let app = public_router(state.clone()).layer(MockConnectInfo(peer));
    let admin = admin_router(state).layer(MockConnectInfo(peer));
    TestApp {
        app,
        admin,
        store,
        _dir: dir,
    }
}

async fn post_admin(ta: &TestApp, uri: &str, bearer: Option<&str>, body: &str) -> Response {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    ta.admin
        .clone()
        .oneshot(
            builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn get_admin(ta: &TestApp, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    ta.admin
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body_json(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("JSON body")
}

async fn register_default(ta: &TestApp) -> (String, String) {
    let res = post_admin(
        ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        r#"{"allowed_origins": ["https://app.ahaqqu.com"], "data_class": "general"}"#,
    )
    .await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// An app token authorizes through the PUBLIC router (the §2.5.2 split in
/// one flow): registration (admin) → authorize (public).
async fn authorize_status(ta: &TestApp, secret: &str, body: &str) -> u16 {
    let res = ta
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/authorize")
                .header("authorization", format!("Bearer {secret}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    res.status().as_u16()
}

#[tokio::test]
async fn registration_echoes_and_stores_the_policy() {
    let ta = setup().await;
    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        &json!({
            "allowed_origins": ["HTTPS://App.ahaqqu.com/", "http://localhost:5173"],
            "data_class": "general",
            "quota_bytes": 1_000_000,
            "quota_objects": 100,
            "max_upload_bytes": 500_000,
            "gc_grace_days": 0,
        })
        .to_string(),
    )
    .await;
    assert_eq!(res.status(), 201);
    let body = body_json(res).await;
    let (app_id, _secret) = body_ids(&body);
    // §2.6: origins are normalized (scheme/host lowercase, path dropped)
    // so the byte-path match is an exact comparison.
    assert_eq!(
        body["allowed_origins"],
        json!(["https://app.ahaqqu.com", "http://localhost:5173"])
    );
    assert_eq!(body["data_class"], "general");
    assert_eq!(body["quota_bytes"], 1_000_000);
    assert_eq!(body["quota_objects"], 100);
    assert_eq!(body["max_upload_bytes"], 500_000);
    // §3.2/§9.1.9: the per-app grace override may be 0 (the vault's
    // hard-delete contract) — echoed and listed.
    assert_eq!(body["gc_grace_days"], 0);

    // The §6 list view shows the same policy + state.
    let res = get_admin(&ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN)).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let apps = body["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0]["app_id"], app_id.as_str());
    assert_eq!(
        apps[0]["allowed_origins"],
        json!(["https://app.ahaqqu.com", "http://localhost:5173"])
    );
    assert_eq!(apps[0]["quota_bytes"], 1_000_000);
    assert_eq!(apps[0]["gc_grace_days"], 0);
    assert_eq!(apps[0]["revoked_at"], Value::Null);
}

/// §3.2/§9.1.9: the per-app grace override accepts 0 (vault hard-delete)
/// and rejects negative days; an omitted field registers the global
/// default (no row override).
#[tokio::test]
async fn gc_grace_days_accepts_zero_and_rejects_negatives() {
    let ta = setup().await;
    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        &json!({ "gc_grace_days": -1 }).to_string(),
    )
    .await;
    assert_eq!(res.status(), 400);
    assert_eq!(ta.store.list_apps().await.unwrap().len(), 0);

    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        &json!({}).to_string(),
    )
    .await;
    assert_eq!(res.status(), 201);
    let body = body_json(res).await;
    assert_eq!(
        body["gc_grace_days"],
        Value::Null,
        "omitted = global default"
    );
}

fn body_ids(body: &Value) -> (String, String) {
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn an_empty_body_registers_a_server_side_default_app() {
    let ta = setup().await;
    let res = post_admin(&ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), "").await;
    assert_eq!(res.status(), 201);
    let body = body_json(res).await;
    assert_eq!(body["allowed_origins"], json!([]));
    assert_eq!(body["data_class"], "general");
    assert_eq!(body["quota_bytes"], Value::Null);
}

#[tokio::test]
async fn unusable_origins_are_a_registration_error() {
    let ta = setup().await;
    for bad in [
        "null",
        "ftp://x.example",
        "https://x.example/path",
        "not-an-origin",
    ] {
        let body = json!({ "allowed_origins": [bad] }).to_string();
        let res = post_admin(&ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), &body).await;
        assert_eq!(res.status(), 400, "{bad:?} must be rejected");
        let err = body_json(res).await;
        assert!(
            err["error"]["message"]
                .as_str()
                .unwrap()
                .contains("allowed_origins"),
            "{bad:?}: {err}"
        );
    }
    // Nothing was registered for the rejected shapes.
    assert_eq!(ta.store.list_apps().await.unwrap().len(), 0);
}

#[tokio::test]
async fn identity_data_class_is_gated_on_the_at_rest_attestation() {
    // No attestation configured → the §5.4 gate refuses (503) and the
    // credential row never exists.
    let ta = setup_with_attestation(None).await;
    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        r#"{"data_class": "identity"}"#,
    )
    .await;
    assert_eq!(res.status(), 503);
    let err = body_json(res).await;
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("attestation"),
        "{err}"
    );
    assert_eq!(ta.store.list_apps().await.unwrap().len(), 0);
    // The refusal is audited (§5.5).
    assert_eq!(
        ta.store
            .audit_action_count("admin.app.reject")
            .await
            .unwrap(),
        1
    );

    // A configured-but-missing file is equally unattested.
    let ta = setup_with_attestation(Some(false)).await;
    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        r#"{"data_class": "identity"}"#,
    )
    .await;
    assert_eq!(res.status(), 503);
    assert_eq!(ta.store.list_apps().await.unwrap().len(), 0);

    // With the attestation present, identity registration succeeds.
    let ta = setup_with_attestation(Some(true)).await;
    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        r#"{"data_class": "identity"}"#,
    )
    .await;
    assert_eq!(res.status(), 201);
    let body = body_json(res).await;
    assert_eq!(body["data_class"], "identity");
    let (app_id, _) = body_ids(&body);
    let apps = ta.store.list_apps().await.unwrap();
    assert_eq!(apps[0].app_id, app_id);
    assert_eq!(apps[0].data_class, "identity");
}

#[tokio::test]
async fn unknown_data_classes_and_bad_quotas_are_rejected() {
    let ta = setup().await;
    for bad in [
        r#"{"data_class": "secret"}"#,
        r#"{"quota_bytes": 0}"#,
        r#"{"quota_bytes": -5}"#,
        r#"{"quota_objects": 0}"#,
        r#"{"max_upload_bytes": 0}"#,
        // Over the configured §7.3 ceiling (100 MiB = 104857600 here).
        r#"{"max_upload_bytes": 104857601}"#,
    ] {
        let res = post_admin(&ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), bad).await;
        assert_eq!(res.status(), 400, "{bad} must be rejected");
    }
    assert_eq!(ta.store.list_apps().await.unwrap().len(), 0);
}

#[tokio::test]
async fn admin_list_requires_the_admin_token() {
    let ta = setup().await;
    let res = get_admin(&ta, "/v1/internal/admin/apps", None).await;
    assert_eq!(res.status(), 401);
    let res = get_admin(&ta, "/v1/internal/admin/apps", Some("wrong")).await;
    assert_eq!(res.status(), 401);
}

/// §2.3: revocation is immediate for the app token (authorize 401), and a
/// second revoke of the same id is a typed 404.
#[tokio::test]
async fn revocation_stops_authentication_and_is_audited() {
    let ta = setup().await;
    let (app_id, secret) = register_default(&ta).await;

    // The fresh token authenticates (a GET intent for a missing doc is a
    // 404 — but past the 401, proving authn worked).
    assert_eq!(
        authorize_status(
            &ta,
            &secret,
            r#"{"method": "get", "doc_id": "01JNOPE", "subject": "s"}"#
        )
        .await,
        404
    );

    let res = post_admin(
        &ta,
        &format!("/v1/internal/admin/apps/{app_id}/revoke"),
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["app_id"], app_id.as_str());
    assert!(body["revoked_at"].is_u64());

    // Revoked: the token never authenticates again (§2.3).
    assert_eq!(
        authorize_status(
            &ta,
            &secret,
            r#"{"method": "get", "doc_id": "01JNOPE", "subject": "s"}"#
        )
        .await,
        401
    );

    // Unknown-app revoke is a typed 404 + reject row.
    let res = post_admin(
        &ta,
        "/v1/internal/admin/apps/app_unknown/revoke",
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 404);

    // The revocation and the reject are audited (§5.5).
    assert_eq!(
        ta.store
            .audit_action_count("admin.app.revoked")
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        ta.store
            .audit_action_count("admin.app.reject")
            .await
            .unwrap(),
        1
    );
}

/// §2.5.2: the admin surface lives on its own listener — the public router
/// answers the uniform 404 for every internal/admin path, even from
/// loopback with the right token.
#[tokio::test]
async fn admin_paths_on_the_public_listener_are_a_uniform_404() {
    let ta = setup().await;
    for uri in [
        "/v1/internal/admin/apps",
        "/v1/internal/admin/gc",
        "/v1/internal/admin/apps/app_x/revoke",
        "/v1/internal/anything",
    ] {
        let res = ta
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 404, "{uri}");
        let body = body_json(res).await;
        assert_eq!(body["error"]["message"], "document not found", "{uri}");
    }
}
