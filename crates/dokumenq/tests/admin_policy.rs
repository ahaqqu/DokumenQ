//! End-to-end admin PATCH + secret-rotation tests over the §6 internal
//! admin surface: the policy update (§6 PATCH — registration's validators,
//! one copy, no drift), the tri-state clear semantics, the §5.4 data-class
//! gate, secret rotation (§6 rotate — new secret shown exactly once, the
//! old one invalid immediately, §2.3 "issue new credential, revoke old"),
//! the gate family (§5.8: non-loopback bare 404, wrong token typed 401 +
//! `admin.reject`, wrong-method 405/404 split), and the §5.5 audit rows.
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
use sqlx::Row;
use tower::ServiceExt;

use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::Store;
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey, TTL_MAX_HARD_CAP_SECS};
use dokumenq::storage::ObjectStore;

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";
const LOOPBACK: &str = "127.0.0.1:4242";
/// The admin surface's one unknown-app answer (the revoke precedent): a
/// typed 404 that never distinguishes app ids.
const ADMIN_404_BODY: &[u8] = br#"{"error":{"code":"not_found","message":"app not found"}}"#;

struct TestApp {
    state: AppState,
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
    TestApp {
        state,
        store,
        _dir: dir,
    }
}

/// The public/admin router at a CHOSEN peer address — the §5.8 gate and the
/// §5.7 buckets read ConnectInfo, so the tests control it directly. The
/// §2.5.2 listener split: internal paths belong on the admin router.
fn router_at(ta: &TestApp, addr: &str, uri: &str) -> Router {
    let addr: SocketAddr = addr.parse().unwrap();
    let base = if uri.starts_with("/v1/internal") {
        admin_router(ta.state.clone())
    } else {
        public_router(ta.state.clone())
    };
    base.layer(MockConnectInfo(addr))
}

async fn send(
    ta: &TestApp,
    addr: &str,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: &str,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    router_at(ta, addr, uri)
        .oneshot(
            builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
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

async fn register_app(ta: &TestApp, body: &str) -> (String, String) {
    let res = send(
        ta,
        LOOPBACK,
        "POST",
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        body,
    )
    .await;
    assert_eq!(res.status(), 201, "registration must succeed: {body}");
    let json = body_json(res).await;
    (
        json["app_id"].as_str().unwrap().to_string(),
        json["secret"].as_str().unwrap().to_string(),
    )
}

async fn patch(
    ta: &TestApp,
    addr: &str,
    bearer: Option<&str>,
    app_id: &str,
    body: &str,
) -> Response {
    send(
        ta,
        addr,
        "PATCH",
        &format!("/v1/internal/admin/apps/{app_id}"),
        bearer,
        body,
    )
    .await
}

async fn rotate(ta: &TestApp, addr: &str, bearer: Option<&str>, app_id: &str) -> Response {
    send(
        ta,
        addr,
        "POST",
        &format!("/v1/internal/admin/apps/{app_id}/rotate"),
        bearer,
        "",
    )
    .await
}

async fn list_apps(ta: &TestApp) -> Value {
    let res = send(
        ta,
        LOOPBACK,
        "GET",
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 200);
    body_json(res).await
}

/// An app token authorizes through the PUBLIC router: a 404 (past the 401)
/// proves authn worked; a 413 proves the patched policy is ENFORCED.
async fn authorize_status(ta: &TestApp, secret: &str, body: &str) -> u16 {
    let res = send(ta, LOOPBACK, "POST", "/v1/authorize", Some(secret), body).await;
    res.status().as_u16()
}

async fn audit_count(ta: &TestApp, action: &str) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?1")
        .bind(action)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get::<i64, _>("n")
}

// ---------------------------------------------------------------------------
// PATCH — the happy path (§6 PATCH, §2.3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn patch_updates_the_policy_and_returns_the_view() {
    let ta = setup().await;
    let (app_id, secret) =
        register_app(&ta, r#"{"allowed_origins": ["https://old.example"]}"#).await;

    let res = patch(
        &ta,
        LOOPBACK,
        Some(ADMIN_TOKEN),
        &app_id,
        &json!({
            "allowed_origins": ["https://new.example", "https://new.example"],
            "data_class": "general",
            "quota_bytes": 1_000_000,
            "quota_objects": 50,
            "max_upload_bytes": 4096,
            "gc_grace_days": 7,
        })
        .to_string(),
    )
    .await;
    assert_eq!(res.status(), 200);
    let view = body_json(res).await;

    // The response IS the §6 policy view — the list row shape, no secret
    // material (task contract).
    assert_eq!(view["app_id"], app_id.as_str());
    // §2.6: origins normalized + deduped, echoed verbatim on match.
    assert_eq!(view["allowed_origins"], json!(["https://new.example"]));
    assert_eq!(view["data_class"], "general");
    assert_eq!(view["quota_bytes"], 1_000_000);
    assert_eq!(view["quota_objects"], 50);
    assert_eq!(view["max_upload_bytes"], 4096);
    assert_eq!(view["gc_grace_days"], 7);
    assert!(view["created_at"].is_u64());
    assert_eq!(view["revoked_at"], Value::Null);
    assert!(
        view.get("secret").is_none(),
        "a policy update never carries secret material"
    );

    // The list view reflects the same policy (one shape, §5.4).
    let apps = list_apps(&ta).await["apps"].as_array().unwrap().clone();
    let listed = apps
        .iter()
        .find(|a| a["app_id"] == app_id.as_str())
        .unwrap();
    assert_eq!(listed["allowed_origins"], json!(["https://new.example"]));
    assert_eq!(listed["quota_bytes"], 1_000_000);
    assert_eq!(listed["max_upload_bytes"], 4096);
    assert_eq!(listed["gc_grace_days"], 7);

    // The patch is ENFORCED, not just stored: the new per-object cap gates
    // the next authorize (§2.3 — the cap is checked at mint time).
    let status = authorize_status(
        &ta,
        &secret,
        r#"{"method":"put","size":5000,"mime":"application/pdf","subject":"s"}"#,
    )
    .await;
    assert_eq!(status, 413, "the patched cap binds immediately");

    // Audited (§5.5).
    assert_eq!(audit_count(&ta, "admin.app.updated").await, 1);
}

/// Tri-state PATCH semantics: omitted = untouched, `null` = clear, a value =
/// set (validated). `{}` is a no-op read of the current policy.
#[tokio::test]
async fn patch_is_tri_state_omitted_null_and_set() {
    let ta = setup().await;
    let (app_id, secret) = register_app(
        &ta,
        r#"{"allowed_origins": ["https://a.example"], "quota_bytes": 500,
            "quota_objects": 5, "max_upload_bytes": 512, "gc_grace_days": 3}"#,
    )
    .await;

    // {} — no-op: the view comes back unchanged, nothing else is touched.
    let res = patch(&ta, LOOPBACK, Some(ADMIN_TOKEN), &app_id, "{}").await;
    assert_eq!(res.status(), 200);
    let view = body_json(res).await;
    assert_eq!(view["quota_bytes"], 500);
    assert_eq!(view["gc_grace_days"], 3);
    assert_eq!(view["allowed_origins"], json!(["https://a.example"]));

    // null clears the overrides (unlimited quotas, the global window, no
    // origins) without touching the fields left omitted.
    let res = patch(
        &ta,
        LOOPBACK,
        Some(ADMIN_TOKEN),
        &app_id,
        r#"{"quota_bytes": null, "gc_grace_days": null, "max_upload_bytes": null}"#,
    )
    .await;
    assert_eq!(res.status(), 200);
    let view = body_json(res).await;
    assert_eq!(view["quota_bytes"], Value::Null, "cleared to unlimited");
    assert_eq!(view["max_upload_bytes"], Value::Null, "cleared");
    assert_eq!(view["gc_grace_days"], Value::Null, "global default again");
    assert_eq!(view["quota_objects"], 5, "omitted field untouched");
    assert_eq!(
        view["allowed_origins"],
        json!(["https://a.example"]),
        "omitted field untouched"
    );

    // The clear is real: a size that was over the old cap now authorizes.
    let status = authorize_status(
        &ta,
        &secret,
        r#"{"method":"put","size":900,"mime":"application/pdf","subject":"s"}"#,
    )
    .await;
    assert_eq!(status, 200, "no per-object cap remains");

    // Re-set a single field; the cleared ones stay cleared.
    let res = patch(
        &ta,
        LOOPBACK,
        Some(ADMIN_TOKEN),
        &app_id,
        r#"{"quota_bytes": 2048}"#,
    )
    .await;
    assert_eq!(res.status(), 200);
    let view = body_json(res).await;
    assert_eq!(view["quota_bytes"], 2048);
    assert_eq!(view["gc_grace_days"], Value::Null);
}

/// Validation parity (task contract): every field PATCH validates must pass
/// or fail EXACTLY as registration would with the same body — one validator,
/// no drift. gc_grace_days 0 is the parity crown jewel (allowed per app).
#[tokio::test]
async fn patch_validation_matches_registration_field_for_field() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta, "{}").await;

    for body in [
        r#"{"quota_bytes": 0}"#,
        r#"{"quota_bytes": -5}"#,
        r#"{"quota_objects": 0}"#,
        r#"{"max_upload_bytes": 0}"#,
        r#"{"max_upload_bytes": 104857601}"#, // over the 100 MiB ceiling
        r#"{"gc_grace_days": -1}"#,
        r#"{"allowed_origins": ["ftp://not-an-origin"]}"#,
        r#"{"allowed_origins": ["https://ok.example", "nope"]}"#,
        r#"{"data_class": "bogus"}"#,
    ] {
        // Registration's verdict on the same body...
        let reg = send(
            &ta,
            LOOPBACK,
            "POST",
            "/v1/internal/admin/apps",
            Some(ADMIN_TOKEN),
            body,
        )
        .await;
        let reg_status = reg.status();
        let reg_error = body_json(reg).await["error"]["message"].clone();

        // ...PATCH's verdict must match it exactly (§6: no drift).
        let res = patch(&ta, LOOPBACK, Some(ADMIN_TOKEN), &app_id, body).await;
        let status = res.status();
        let error = body_json(res).await["error"]["message"].clone();
        assert_eq!(status, reg_status, "status parity for {body}");
        assert_eq!(error, reg_error, "message parity for {body}");
        assert_eq!(status, 400, "{body}");
    }

    // The parity crown jewel: gc_grace_days 0 is legal on BOTH surfaces
    // (the vault's hard-delete contract, §9.1.9) — and nothing above
    // mutated the policy.
    let res = patch(
        &ta,
        LOOPBACK,
        Some(ADMIN_TOKEN),
        &app_id,
        r#"{"gc_grace_days": 0}"#,
    )
    .await;
    assert_eq!(res.status(), 200);
    assert_eq!(body_json(res).await["gc_grace_days"], 0);

    // The rejects left the stored policy untouched.
    let apps = list_apps(&ta).await["apps"].as_array().unwrap().clone();
    let listed = apps
        .iter()
        .find(|a| a["app_id"] == app_id.as_str())
        .unwrap();
    assert_eq!(listed["gc_grace_days"], 0, "only the legal patch landed");
    assert_eq!(listed["quota_bytes"], Value::Null);
}

/// §5.4 (amendment 1 #4): the identity data class is a provisioning gate on
/// PATCH too — no LUKS attestation, no identity policy, fail-closed 503
/// BEFORE the row changes, with the audited reject row.
#[tokio::test]
async fn patch_identity_data_class_requires_the_attestation() {
    let ta = setup_with_attestation(Some(false)).await;
    let (app_id, _secret) = register_app(&ta, "{}").await;

    let res = patch(
        &ta,
        LOOPBACK,
        Some(ADMIN_TOKEN),
        &app_id,
        r#"{"data_class": "identity"}"#,
    )
    .await;
    assert_eq!(res.status(), 503);
    assert_eq!(audit_count(&ta, "admin.app.reject").await, 1);
    // Fail-closed: the policy is unchanged.
    let apps = list_apps(&ta).await["apps"].as_array().unwrap().clone();
    assert_eq!(apps[0]["data_class"], "general");

    // The attested host accepts it (the same gate registration runs).
    let ta = setup_with_attestation(Some(true)).await;
    let (app_id, _secret) = register_app(&ta, "{}").await;
    let res = patch(
        &ta,
        LOOPBACK,
        Some(ADMIN_TOKEN),
        &app_id,
        r#"{"data_class": "identity"}"#,
    )
    .await;
    assert_eq!(res.status(), 200);
    assert_eq!(body_json(res).await["data_class"], "identity");
}

/// Unknown app: the admin surface's one uniform 404 (the revoke precedent)
/// — byte-identical across PATCH, rotate, and revoke — with the audited
/// reject row.
#[tokio::test]
async fn patch_and_rotate_unknown_apps_answer_the_admin_404() {
    let ta = setup().await;

    let res = patch(&ta, LOOPBACK, Some(ADMIN_TOKEN), "app_nope", "{}").await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, ADMIN_404_BODY);

    let res = rotate(&ta, LOOPBACK, Some(ADMIN_TOKEN), "app_nope").await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, ADMIN_404_BODY);

    // The revoke precedent's bytes (the parity the task pins).
    let res = send(
        &ta,
        LOOPBACK,
        "POST",
        "/v1/internal/admin/apps/app_nope/revoke",
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, ADMIN_404_BODY);

    // Three reject rows — PATCH, rotate, and the revoke precedent's own
    // parity probe above each wrote theirs (§5.5).
    assert_eq!(audit_count(&ta, "admin.app.reject").await, 3);
    assert_eq!(audit_count(&ta, "admin.app.updated").await, 0);
    assert_eq!(audit_count(&ta, "admin.app.rotated").await, 0);
}

// ---------------------------------------------------------------------------
// PATCH/rotate gates (§5.8, §1.3 internal-route identity)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn patch_and_rotate_are_gated_like_every_internal_route() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta, "{}").await;
    let external = "192.168.1.9:51000";

    // Non-loopback peer: the bare empty route-miss 404 — token never
    // compared (even a WRONG token gets the same empty 404), no rows.
    for (method, uri) in [
        ("PATCH", format!("/v1/internal/admin/apps/{app_id}")),
        ("POST", format!("/v1/internal/admin/apps/{app_id}/rotate")),
        // Wrong-method probes: headerless off-loopback, never a 405.
        ("GET", format!("/v1/internal/admin/apps/{app_id}")),
        ("DELETE", format!("/v1/internal/admin/apps/{app_id}")),
        ("GET", format!("/v1/internal/admin/apps/{app_id}/rotate")),
    ] {
        let res = send(&ta, external, method, &uri, Some("wrong-token"), "").await;
        assert_eq!(res.status(), 404, "{method} {uri}");
        assert!(
            res.headers().get("allow").is_none(),
            "{method} {uri}: no Allow header off-loopback"
        );
        let bytes = body_bytes(res).await;
        assert!(bytes.is_empty(), "{method} {uri}: bare body");
    }
    assert_eq!(audit_count(&ta, "admin.reject").await, 0);

    // Loopback with a wrong token: the typed 401 + audited reject.
    let res = patch(&ta, LOOPBACK, Some("wrong"), &app_id, "{}").await;
    assert_eq!(res.status(), 401);
    let res = rotate(&ta, LOOPBACK, Some("wrong"), &app_id).await;
    assert_eq!(res.status(), 401);
    assert_eq!(audit_count(&ta, "admin.reject").await, 2);

    // Loopback method probes keep the 405 + Allow hint (the operator's
    // debugging shape, §1.3).
    let res = send(
        &ta,
        LOOPBACK,
        "GET",
        &format!("/v1/internal/admin/apps/{app_id}"),
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 405);
    assert_eq!(res.headers().get("allow").unwrap(), "PATCH");
    let res = send(
        &ta,
        LOOPBACK,
        "DELETE",
        &format!("/v1/internal/admin/apps/{app_id}/rotate"),
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 405);
    assert_eq!(res.headers().get("allow").unwrap(), "POST");

    // The public listener answers internal/admin paths with the uniform 404
    // regardless of method or token (§2.5.2). Built EXPLICITLY on the public
    // router — the URI-based routing in `router_at` would pick the admin
    // listener for these paths.
    for (method, uri) in [
        ("PATCH", format!("/v1/internal/admin/apps/{app_id}")),
        ("POST", format!("/v1/internal/admin/apps/{app_id}/rotate")),
    ] {
        let res = public_router(ta.state.clone())
            .layer(MockConnectInfo(LOOPBACK.parse::<SocketAddr>().unwrap()))
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri.as_str())
                    .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), 404, "{method} {uri} on the public listener");
        let body = body_json(res).await;
        assert_eq!(body["error"]["message"], "document not found");
    }
}

// ---------------------------------------------------------------------------
// Rotate (§6 rotate, §2.3 rotation = issue new + revoke old)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rotate_mints_a_new_secret_once_and_kills_the_old_one() {
    let ta = setup().await;
    let (app_id, old_secret) = register_app(&ta, "{}").await;

    // The old secret authenticates (a GET intent past the 401 proves it).
    assert_eq!(
        authorize_status(
            &ta,
            &old_secret,
            r#"{"method":"get","doc_id":"01JNOPE","subject":"s"}"#
        )
        .await,
        404
    );

    let res = rotate(&ta, LOOPBACK, Some(ADMIN_TOKEN), &app_id).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let new_secret = body["secret"].as_str().unwrap().to_string();
    assert!(!new_secret.is_empty());
    assert_ne!(new_secret, old_secret, "a fresh credential is minted");
    assert!(body["rotated_at"].is_u64());
    // The response is the policy view + the one-time secret.
    assert_eq!(body["app_id"], app_id.as_str());
    assert!(body.get("allowed_origins").is_some());
    assert!(body.get("revoked_at").is_some());

    // Old secret: INVALID IMMEDIATELY (§2.3 "rotation = issue new
    // credential, revoke old" — the disclosed no-overlap semantics, API.md
    // §9; mirroring revoke's immediacy).
    assert_eq!(
        authorize_status(
            &ta,
            &old_secret,
            r#"{"method":"get","doc_id":"01JNOPE","subject":"s"}"#
        )
        .await,
        401
    );
    // The new secret authenticates.
    assert_eq!(
        authorize_status(
            &ta,
            &new_secret,
            r#"{"method":"get","doc_id":"01JNOPE","subject":"s"}"#
        )
        .await,
        404
    );

    // The plaintext exists EXACTLY once: the list view never carries it.
    let apps = list_apps(&ta).await["apps"].as_array().unwrap().clone();
    assert!(apps[0].get("secret").is_none());
    assert!(apps[0].get("secret_hash").is_none());

    // Audited under the §5.12 rotation name for the app-credential half.
    assert_eq!(audit_count(&ta, "admin.app.rotated").await, 1);
}

/// Rotation composes with revocation honestly: a revoked app's secret can be
/// rotated (the row is the credential of record) but the app STAYS revoked —
/// the new secret does not resurrect authentication (disclosed in API.md).
#[tokio::test]
async fn rotate_on_a_revoked_app_does_not_resurrect_it() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta, "{}").await;
    let res = send(
        &ta,
        LOOPBACK,
        "POST",
        &format!("/v1/internal/admin/apps/{app_id}/revoke"),
        Some(ADMIN_TOKEN),
        "",
    )
    .await;
    assert_eq!(res.status(), 200);

    let res = rotate(&ta, LOOPBACK, Some(ADMIN_TOKEN), &app_id).await;
    assert_eq!(res.status(), 200);
    let new_secret = body_json(res).await["secret"].as_str().unwrap().to_string();
    assert_eq!(
        authorize_status(
            &ta,
            &new_secret,
            r#"{"method":"get","doc_id":"01JNOPE","subject":"s"}"#
        )
        .await,
        401,
        "revocation outlives rotation"
    );
    let apps = body_json(list_apps_json(&ta).await).await["apps"]
        .as_array()
        .unwrap()
        .to_vec();
    assert!(
        apps[0]["revoked_at"].is_u64(),
        "revocation outlives rotation"
    );
}

async fn list_apps_json(ta: &TestApp) -> Response {
    send(
        ta,
        LOOPBACK,
        "GET",
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
        "",
    )
    .await
}

/// Two rotations in a row: each mints a distinct secret and only the newest
/// authenticates; each rotation is its own audited row.
#[tokio::test]
async fn double_rotation_leaves_only_the_latest_secret_valid() {
    let ta = setup().await;
    let (app_id, s0) = register_app(&ta, "{}").await;

    let s1 = body_json(rotate(&ta, LOOPBACK, Some(ADMIN_TOKEN), &app_id).await).await["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let s2 = body_json(rotate(&ta, LOOPBACK, Some(ADMIN_TOKEN), &app_id).await).await["secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(s0, s1);
    assert_ne!(s1, s2);

    for (secret, expected) in [(s0, 401), (s1, 401), (s2, 404)] {
        assert_eq!(
            authorize_status(
                &ta,
                &secret,
                r#"{"method":"get","doc_id":"01JNOPE","subject":"s"}"#
            )
            .await,
            expected,
            "only the latest credential authenticates"
        );
    }
    assert_eq!(audit_count(&ta, "admin.app.rotated").await, 2);
}
