//! End-to-end GC tests over the §6 internal/admin surface: the loopback +
//! admin-token gate (§5.8), the §9 Q6 grace window behind the real router
//! (soft delete via `DELETE /v1/documents`, then collection), byte
//! reclamation after the last ref drop (§3.2 refcounted GC), idempotence,
//! and the §5.5 audit rows. Synthetic secret material only, generated in
//! this file (§5.9).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::Value;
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
const DAY: i64 = 86_400;

struct TestApp {
    state: AppState,
    store: Store,
    objects: ObjectStore,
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
    let limiter = Arc::new(RateLimiter::new(config.rate_limits));
    let admin_token = AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap();
    let objects = ObjectStore::new(&data_root);
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer,
        admin_token,
        objects: objects.clone(),
        limiter,
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    TestApp {
        state,
        store,
        objects,
        _dir: dir,
    }
}

/// Builds the router with a chosen mock peer address — the gate under test
/// reads ConnectInfo, so the tests control it directly.
fn app_at(ta: &TestApp, addr: &str, uri: &str) -> Router {
    let addr: SocketAddr = addr.parse().unwrap();
    // The §2.5.2 listener split: internal/admin paths live on the admin
    // listener router, everything else on the public one.
    let base = if uri.starts_with("/v1/internal") {
        admin_router(ta.state.clone())
    } else {
        public_router(ta.state.clone())
    };
    base.layer(MockConnectInfo(addr))
}

async fn request(
    ta: &TestApp,
    addr: &str,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    app_at(ta, addr, uri)
        .oneshot(builder.body(Body::empty()).unwrap())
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

async fn register_app(ta: &TestApp) -> (String, String) {
    let res = request(
        ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/apps",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// Seeds a document through the sanctioned store path (§3.2) with REAL bytes
/// on disk, so the sweep's purge phase has something to reclaim.
async fn seed_document_with_bytes(ta: &TestApp, app_id: &str, id: &str, content: &[u8]) -> String {
    let mut writer = ta.objects.writer(content.len() as u64).await.unwrap();
    writer.write(content).await.unwrap();
    let stored = writer.finish().await.unwrap();
    ta.store
        .record_upload(
            NewDocument {
                id,
                app_id,
                collection: None,
                owner_subject: "tag1",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: stored.size as i64,
                sha256: &stored.sha256,
                home_node: "node-test",
                created_at: util::unix_now() - 40 * DAY,
            },
            AuditEntry {
                node: "node-test",
                app_id: Some(app_id),
                subject_tag: Some("tag1"),
                action: "object.put",
                document_id: Some(id),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    stored.sha256
}

/// Backdates an object's mtime before the purge stability window.
fn age_object(ta: &TestApp, sha: &str) {
    let path = ta.objects.object_path(sha).unwrap();
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(60)))
        .unwrap();
}

/// Rewrites `deleted_at` — the §9 Q6 window anchor — to simulate a soft
/// delete that happened `days` ago (the endpoint used the real clock).
async fn backdate_delete(ta: &TestApp, id: &str, days_ago: i64) {
    sqlx::query("UPDATE documents SET deleted_at = ?1 WHERE id = ?2")
        .bind(util::unix_now() - days_ago * DAY)
        .bind(id)
        .execute(ta.store.pool())
        .await
        .unwrap();
}

async fn gc_count(ta: &TestApp, action: &str) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?1")
        .bind(action)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n")
}

#[tokio::test]
async fn gc_endpoint_gates_non_loopback_peers_and_bad_tokens() {
    let ta = setup().await;

    // Non-loopback peer: route-miss 404, token never compared, no rows.
    let res = request(
        &ta,
        "10.0.0.9:5000",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 404);
    assert_eq!(gc_count(&ta, "admin.reject").await, 0);

    // Loopback with a wrong token: 401 + audited reject (§5.5).
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some("nope"),
    )
    .await;
    assert_eq!(res.status(), 401);
    assert_eq!(gc_count(&ta, "admin.reject").await, 1);
}

#[tokio::test]
async fn gc_sweep_collects_expired_documents_end_to_end() {
    let ta = setup().await;
    let (app_id, app_secret) = register_app(&ta).await;
    let content = b"gc-end-to-end".to_vec();
    let sha = seed_document_with_bytes(&ta, &app_id, "doc-gc", &content).await;
    age_object(&ta, &sha);

    // Soft delete through the real §6 endpoint, then backdate past the
    // §9 Q6 grace window.
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "DELETE",
        "/v1/documents/doc-gc",
        Some(&app_secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    backdate_delete(&ta, "doc-gc", 31).await;

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 200);
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 1);
    assert_eq!(summary["objects_purged"], 1);
    assert_eq!(summary["bytes_freed"], content.len() as u64);
    assert_eq!(summary["documents_remaining"], false);

    // The document is fully collected: row gone, ref gone, bytes reclaimed.
    let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM documents WHERE id = 'doc-gc'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("n");
    assert_eq!(rows, 0);
    assert!(!ta.objects.object_path(&sha).unwrap().exists());
    assert_eq!(gc_count(&ta, "gc.document.collect").await, 1);
    // Each purge is a pair (R6-A3): the fail-closed `purging` gate row plus
    // the best-effort outcome row.
    assert_eq!(gc_count(&ta, "gc.object.purge").await, 2);
    assert_eq!(gc_count(&ta, "gc.sweep").await, 1);
}

/// The §9 Q6 window through the router: a 29-day-old soft delete survives,
/// a 31-day-old one collects; a second run is a no-op (idempotence).
#[tokio::test]
async fn gc_sweep_respects_the_grace_window_and_repeats_cleanly() {
    let ta = setup().await;
    let (app_id, app_secret) = register_app(&ta).await;
    let sha_a = seed_document_with_bytes(&ta, &app_id, "doc-a", b"kept-payload").await;
    let sha_b = seed_document_with_bytes(&ta, &app_id, "doc-b", b"gone-payload").await;
    age_object(&ta, &sha_a);
    age_object(&ta, &sha_b);
    for id in ["doc-a", "doc-b"] {
        let res = request(
            &ta,
            "127.0.0.1:4242",
            "DELETE",
            &format!("/v1/documents/{id}"),
            Some(&app_secret),
        )
        .await;
        assert_eq!(res.status(), 200);
    }
    backdate_delete(&ta, "doc-a", 29).await;
    backdate_delete(&ta, "doc-b", 31).await;

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 200);
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 1, "only the 31-day-old");
    assert!(object_alive(&ta, &sha_a));
    assert!(!object_alive(&ta, &sha_b));

    // Second run: nothing left to do — the no-op run's summary says so.
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 0);
    assert_eq!(summary["objects_purged"], 0);
    assert_eq!(gc_count(&ta, "gc.document.collect").await, 1);
    // The first run's purge pair; the no-op re-run adds no rows (R6-A3).
    assert_eq!(gc_count(&ta, "gc.object.purge").await, 2);
    assert_eq!(gc_count(&ta, "gc.sweep").await, 2);
    assert!(object_alive(&ta, &sha_a), "survivor untouched by re-runs");
}

/// §3.2 dedupe: bytes stay while ANY sibling holds a ref — live or
/// soft-deleted — and go only with the last one.
#[tokio::test]
async fn gc_sweep_keeps_bytes_while_a_dedupe_sibling_lives() {
    let ta = setup().await;
    let (app_id, app_secret) = register_app(&ta).await;
    let content = b"shared-across-docs";
    let sha = seed_document_with_bytes(&ta, &app_id, "doc-live", content).await;
    // A second document over the same content (§3.1 content addressing →
    // the same sha; §3.2 per-app dedupe → two refs, one object).
    let sha_sibling = seed_document_with_bytes(&ta, &app_id, "doc-sibling", content).await;
    assert_eq!(sha, sha_sibling, "same content → one object");
    age_object(&ta, &sha);

    // Soft-delete + backdate the SIBLING only: its collection must drop one
    // ref while the live document's ref keeps the bytes.
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "DELETE",
        "/v1/documents/doc-sibling",
        Some(&app_secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    backdate_delete(&ta, "doc-sibling", 31).await;

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 1);
    assert_eq!(
        summary["objects_purged"], 0,
        "the live sibling's ref keeps the bytes"
    );
    assert!(object_alive(&ta, &sha));

    // Last ref drops → bytes go on the next run.
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "DELETE",
        "/v1/documents/doc-live",
        Some(&app_secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    backdate_delete(&ta, "doc-live", 31).await;
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 1);
    assert_eq!(summary["objects_purged"], 1);
    assert!(!object_alive(&ta, &sha));
}

fn object_alive(ta: &TestApp, sha: &str) -> bool {
    ta.objects.object_path(sha).unwrap().exists()
}

#[tokio::test]
async fn gc_sweep_purges_orphan_bytes_not_attached_to_any_document() {
    let ta = setup().await;
    // Bytes with no document — the crash-between-rename-and-manifest shape
    // (§3.1 acknowledges these as benign content-addressed orphans).
    let mut writer = ta.objects.writer(64).await.unwrap();
    writer.write(b"orphaned-payload").await.unwrap();
    let orphan = writer.finish().await.unwrap().sha256;
    age_object(&ta, &orphan);

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 200);
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 0);
    assert_eq!(summary["objects_purged"], 1);
    assert!(!object_alive(&ta, &orphan));
    // The purge pair (R6-A3): gate row + outcome row.
    assert_eq!(gc_count(&ta, "gc.object.purge").await, 2);
}

/// Nothing in the request body or query is needed; an empty POST is the
/// whole contract (the summary is the response, §6 admin & ops).
///
/// R6-A4: a wrong-method probe must not leak route existence to outsiders —
/// a non-loopback GET answers the same empty route-miss 404 the POST gate
/// gives non-loopback peers (never axum's route-confirming 405), while a
/// loopback probe keeps the 405 + Allow hint for the operator debugging
/// locally. No audit rows on either shape.
///
/// D1-A1/D1-A2: the non-loopback branch pins the response HEADERS too —
/// axum's MethodRouter stamps the routed methods' `Allow` onto custom
/// fallback responses (status-agnostic), so without the any()-shaped
/// builder the 404 would carry `allow: POST` and still confirm the route.
#[tokio::test]
async fn gc_endpoint_rejects_wrong_methods_like_the_rest_of_the_surface() {
    let ta = setup().await;

    // Loopback: the operator's method hint survives.
    let res = request(
        &ta,
        "127.0.0.1:4242",
        "GET",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 405, "wrong method on a routed path");
    assert_eq!(
        res.headers()["allow"],
        "POST",
        "405 carries the allowed method (RFC 9110 §10.2.2)"
    );

    // Non-loopback: the route-miss 404, token ignored, no rows, no body, and
    // no Allow header — indistinguishable from a missing route (§2.3
    // no-existence-leak style).
    let res = request(
        &ta,
        "10.0.0.9:5000",
        "GET",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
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
    assert_eq!(gc_count(&ta, "admin.reject").await, 0, "no rows for probes");
}

#[tokio::test]
async fn gc_summary_is_not_leaked_to_unauthenticated_callers() {
    let ta = setup().await;
    // No bearer at all: same 401 + reject row as a wrong token (§5.5).
    let res = request(&ta, "127.0.0.1:4242", "POST", "/v1/internal/admin/gc", None).await;
    assert_eq!(res.status(), 401);
    assert_eq!(gc_count(&ta, "admin.reject").await, 1);
}

// ---------------------------------------------------------------------------
// §3.2/§9.1.9 per-app GC grace override
// ---------------------------------------------------------------------------

use dokumenq::manifest::{DataClass, NewAppCredential};

/// Registers a credential directly (fixtures go through the store) with the
/// §3.2 per-app grace override.
async fn register_app_with_grace(ta: &TestApp, app_id: &str, gc_grace_days: Option<i64>) {
    ta.store
        .insert_app_credential(NewAppCredential {
            app_id,
            secret_hash: &format!("hash-{app_id}"),
            allowed_origins_json: "[]",
            data_class: DataClass::General,
            quota_bytes: None,
            quota_objects: None,
            max_upload_bytes: None,
            gc_grace_days,
            created_at: util::unix_now(),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn per_app_zero_grace_hard_deletes_immediately() {
    let ta = setup().await;

    // The vault-shaped app: gc_grace_days = 0 — its promise (#388) is that
    // hard delete removes object AND metadata, so the undo window must not
    // apply. A sibling app inherits the global 30-day window.
    register_app_with_grace(&ta, "app-vault", Some(0)).await;
    register_app_with_grace(&ta, "app-global", None).await;
    let sha_vault = seed_document_with_bytes(&ta, "app-vault", "doc-vault", b"vault bytes").await;
    let sha_global =
        seed_document_with_bytes(&ta, "app-global", "doc-global", b"global bytes").await;
    // The purge phase's mtime stability guard defers fresh objects; the
    // soft deletes below are simulated as old, so age the bytes to match.
    age_object(&ta, &sha_vault);
    age_object(&ta, &sha_global);
    // Soft-delete directly (the API path needs the real bearer): the vault
    // document is deleted NOW (0-day grace), the global one 5 days ago.
    sqlx::query("UPDATE documents SET deleted_at = ?1 WHERE id = 'doc-vault'")
        .bind(util::unix_now())
        .execute(ta.store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE documents SET deleted_at = ?1 WHERE id = 'doc-global'")
        .bind(util::unix_now() - 5 * DAY)
        .execute(ta.store.pool())
        .await
        .unwrap();

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 200);
    let summary = body_json(res).await;
    assert_eq!(
        summary["documents_collected"], 1,
        "only the 0-day app's fresh deletion is past ITS window"
    );
    assert!(
        !object_alive(&ta, &sha_vault),
        "0-day grace = hard delete now"
    );
    assert!(
        object_alive(&ta, &sha_global),
        "the global app's 5-day-old deletion is still inside the 30-day window"
    );
    // Tombstones: audit rows survive the collected document (§3.2 no-FK).
    assert_eq!(gc_count(&ta, "gc.document.collect").await, 1);
}

#[tokio::test]
async fn per_app_longer_grace_overrides_the_global_window() {
    let ta = setup().await;

    // A 60-day window WIDENS the effective cutoff: a 40-day-old deletion is
    // still undo-able for this app while the global app's is long gone.
    register_app_with_grace(&ta, "app-slow", Some(60)).await;
    register_app_with_grace(&ta, "app-default", None).await;
    let sha_slow = seed_document_with_bytes(&ta, "app-slow", "doc-slow", b"slow bytes").await;
    let sha_default =
        seed_document_with_bytes(&ta, "app-default", "doc-default", b"default bytes").await;
    age_object(&ta, &sha_slow);
    age_object(&ta, &sha_default);
    sqlx::query("UPDATE documents SET deleted_at = ?1 WHERE id = 'doc-slow'")
        .bind(util::unix_now() - 40 * DAY)
        .execute(ta.store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE documents SET deleted_at = ?1 WHERE id = 'doc-default'")
        .bind(util::unix_now() - 40 * DAY)
        .execute(ta.store.pool())
        .await
        .unwrap();

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 200);
    let summary = body_json(res).await;
    assert_eq!(summary["documents_collected"], 1, "only the global app's");
    let slow_left: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM documents WHERE id = 'doc-slow'")
        .fetch_one(ta.store.pool())
        .await
        .unwrap();
    assert_eq!(
        slow_left.0, 1,
        "the 60-day app keeps its 40-day-old tombstone"
    );
}

#[tokio::test]
async fn credential_less_documents_inherit_the_global_window() {
    let ta = setup().await;
    // No app_credentials row at all: the LEFT JOIN yields NULL → global.
    seed_document_with_bytes(&ta, "app-orphan-cred", "doc-orphan-cred", b"orphan bytes").await;
    sqlx::query("UPDATE documents SET deleted_at = ?1 WHERE id = 'doc-orphan-cred'")
        .bind(util::unix_now() - 5 * DAY)
        .execute(ta.store.pool())
        .await
        .unwrap();

    let res = request(
        &ta,
        "127.0.0.1:4242",
        "POST",
        "/v1/internal/admin/gc",
        Some(ADMIN_TOKEN),
    )
    .await;
    assert_eq!(res.status(), 200);
    let summary = body_json(res).await;
    assert_eq!(
        summary["documents_collected"], 0,
        "inside the 30-day window"
    );
}
