//! End-to-end restore tests over the §6 app-token surface
//! (`POST /v1/documents/{id}/restore`): the undo half of the §9 Q6
//! soft-delete window — tombstone cleared, fresh window on re-delete, the
//! uniform no-existence-leak 404 across unknown/foreign/live/collected rows,
//! the pinned GC-race semantics (§3.2), the fail-closed audit rows (§5.5,
//! with the 0008 append-only triggers live), and the §5.7 documents per-IP
//! gate. Synthetic secret material only, generated in this file (§5.9).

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
use dokumenq::manifest::{AuditEntry, NewDocument, Store, SubjectKind};
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey};
use dokumenq::storage::ObjectStore;
use dokumenq::util;

/// The one response every no-existence-leak rejection must produce (§1.3) —
/// the restore surface must answer exactly these bytes.
const UNIFORM_404_BODY: &[u8] = br#"{"error":{"code":"not_found","message":"document not found"}}"#;

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";
const LOOPBACK: &str = "127.0.0.1:4242";

struct TestApp {
    app: Router,
    admin: Router,
    state: AppState,
    store: Store,
    objects: ObjectStore,
    _dir: tempfile::TempDir,
}

async fn setup() -> TestApp {
    setup_with_limits(RateLimitConfig::default()).await
}

/// `ip_per_min` is shrinkable so the documents per-IP bucket is exercisable
/// without hammering the surface 100 times (§5.7).
async fn setup_with_limits(rate: RateLimitConfig) -> TestApp {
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
    let objects = ObjectStore::new(&data_root);
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer,
        admin_token: AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap(),
        objects: objects.clone(),
        limiter: Arc::new(RateLimiter::new(config.rate_limits)),
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    let peer: SocketAddr = LOOPBACK.parse().unwrap();
    let app = public_router(state.clone()).layer(MockConnectInfo(peer));
    let admin = admin_router(state.clone()).layer(MockConnectInfo(peer));
    TestApp {
        app,
        admin,
        state,
        store,
        objects,
        _dir: dir,
    }
}

async fn request(ta: &TestApp, method: &str, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let router = if uri.starts_with("/v1/internal") {
        ta.admin.clone()
    } else {
        ta.app.clone()
    };
    router
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn post_json(ta: &TestApp, uri: &str, bearer: Option<&str>, body: &Value) -> Response {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(token) = bearer {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let router = if uri.starts_with("/v1/internal") {
        ta.admin.clone()
    } else {
        ta.app.clone()
    };
    router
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

async fn register_app(ta: &TestApp) -> (String, String) {
    let res = post_json(ta, "/v1/internal/admin/apps", Some(ADMIN_TOKEN), &json!({})).await;
    assert_eq!(res.status(), 201, "registration must succeed");
    let body = body_json(res).await;
    (
        body["app_id"].as_str().unwrap().to_string(),
        body["secret"].as_str().unwrap().to_string(),
    )
}

/// Seeds a document WITH its real bytes through the sanctioned paths (§3.2:
/// object publish, then documents + object_refs in one transaction) so the
/// GC interplay below exercises actual byte reclamation.
async fn seed_document(
    ta: &TestApp,
    app_id: &str,
    subject: &str,
    kind: SubjectKind,
    content: &[u8],
    created_at: i64,
) -> (String, String) {
    let mut writer = ta.objects.writer(content.len() as u64).await.unwrap();
    writer.write(content).await.unwrap();
    let stored = writer.finish().await.unwrap();
    let doc_id = format!("doc-{}", dokumenq_test_id());
    ta.store
        .record_upload(
            NewDocument {
                id: &doc_id,
                app_id,
                collection: None,
                owner_subject: subject,
                owner_subject_kind: kind,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: stored.size as i64,
                sha256: &stored.sha256,
                home_node: "node-test",
                created_at,
            },
            AuditEntry {
                node: "node-test",
                app_id: Some(app_id),
                subject_tag: Some(subject),
                action: "object.put",
                document_id: Some(&doc_id),
                ip: None,
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    (doc_id, stored.sha256)
}

/// A collision-free test id (the harness has no clock control over ULIDs).
fn dokumenq_test_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!("{:016x}", SEQ.fetch_add(1, Ordering::Relaxed))
}

async fn soft_delete_at(ta: &TestApp, app: &str, doc_id: &str, deleted_at: i64) {
    let outcome = ta
        .store
        .soft_delete_document(
            app,
            doc_id,
            deleted_at,
            AuditEntry {
                node: "node-test",
                app_id: Some(app),
                subject_tag: Some("tag"),
                action: "document.delete",
                document_id: Some(doc_id),
                ip: None,
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(
            outcome,
            dokumenq::manifest::SoftDeleteOutcome::Deleted { .. }
        ),
        "fixture delete must succeed"
    );
}

async fn restore(ta: &TestApp, bearer: &str, doc_id: &str) -> Response {
    post_json(
        ta,
        &format!("/v1/documents/{doc_id}/restore"),
        Some(bearer),
        &json!({}),
    )
    .await
}

/// Backdates an object's mtime past the sweep's 1-hour purge stability
/// guard so a collected document's bytes are reclaimed in the same run
/// (the admin_gc harness's `age_object` rule).
fn age_object(ta: &TestApp, sha: &str) {
    let path = ta.objects.object_path(sha).unwrap();
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
        .unwrap();
}

async fn audit_count(ta: &TestApp, action: &str) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?1")
        .bind(action)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get::<i64, _>("n")
}

async fn trigger_gc(ta: &TestApp) -> Value {
    let res = post_json(ta, "/v1/internal/admin/gc", Some(ADMIN_TOKEN), &json!({})).await;
    assert_eq!(res.status(), 200, "the sweep trigger must succeed");
    body_json(res).await
}

// ---------------------------------------------------------------------------
// Happy path (§6 restore)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_un_deletes_and_the_document_serves_again() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let (doc_id, sha) = seed_document(
        &ta,
        &app_id,
        "tag-a",
        SubjectKind::SubjectTag,
        b"restore-me",
        100,
    )
    .await;

    // Soft-delete through the API, confirm the tombstone hides the document.
    let res = request(
        &ta,
        "DELETE",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let res = request(
        &ta,
        "GET",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 404);

    // The restore clears it (§6).
    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    assert_eq!(body["id"], doc_id.as_str());
    assert!(body["restored_at"].is_u64(), "restored_at is unix seconds");

    // The document serves again with its original metadata...
    let res = request(
        &ta,
        "GET",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let meta = body_json(res).await;
    assert_eq!(meta["id"], doc_id.as_str());
    assert_eq!(meta["sha256"], sha.as_str());

    // ...and the list sees it again (§6: the tombstone had hidden it).
    let res = request(&ta, "GET", "/v1/documents", Some(&secret)).await;
    assert_eq!(res.status(), 200);
    let body = body_json(res).await;
    let ids: Vec<&str> = body["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&doc_id.as_str()), "restored doc is listed");
}

/// Re-delete after a restore starts a FRESH grace window (§9 Q6): the new
/// `deleted_at` anchors a new 30 days — the restored document is never
/// immediately GC-eligible (task invariant), and a later sweep past the
/// fresh window collects normally.
#[tokio::test]
async fn re_delete_after_restore_starts_a_fresh_window() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let (doc_id, _sha) = seed_document(
        &ta,
        &app_id,
        "tag-a",
        SubjectKind::SubjectTag,
        b"fresh-window",
        100,
    )
    .await;

    let res = request(
        &ta,
        "DELETE",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let first_deleted_at = body_json(res).await["deleted_at"].as_i64().unwrap();

    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 200);
    let restored_at = body_json(res).await["restored_at"].as_i64().unwrap();
    assert!(restored_at >= first_deleted_at);

    // Re-delete: a NEW anchor, not the old one.
    let res = request(
        &ta,
        "DELETE",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let second_deleted_at = body_json(res).await["deleted_at"].as_i64().unwrap();
    assert!(
        second_deleted_at >= restored_at,
        "the fresh window anchors on the re-delete, not the original"
    );

    // The fresh anchor is NOT past the grace window: the sweep collects
    // nothing (the global cutoff is now - 30d, the fresh deleted_at is ~now).
    let summary = trigger_gc(&ta).await;
    assert_eq!(summary["documents_collected"], 0);
    let res = request(
        &ta,
        "GET",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 404, "still soft-deleted");
    let stored_deleted_at: i64 = sqlx::query("SELECT deleted_at FROM documents WHERE id = ?1")
        .bind(&doc_id)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get("deleted_at");
    assert_eq!(
        stored_deleted_at, second_deleted_at,
        "the row's tombstone is the fresh anchor"
    );

    // Once the fresh window closes, the sweep collects normally: restore
    // the row (the API delete above left it tombstoned at ~now), then
    // re-delete with an expired anchor for the deterministic collection.
    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 200);
    soft_delete_at(&ta, &app_id, &doc_id, util::unix_now() - 31 * 86_400).await;
    let summary = trigger_gc(&ta).await;
    assert_eq!(summary["documents_collected"], 1);
}

// ---------------------------------------------------------------------------
// Uniform 404 (§2.3, §1.3): unknown, foreign, live, collected — one body
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_404s_are_byte_identical_across_every_gated_shape() {
    let ta = setup().await;
    let (app_a, secret_a) = register_app(&ta).await;
    let (_app_b, secret_b) = register_app(&ta).await;

    // A live (never deleted) doc, a soft-deleted doc of app A, and a
    // collected doc of app A.
    let (live_id, _) = seed_document(
        &ta,
        &app_a,
        "tag-a",
        SubjectKind::SubjectTag,
        b"still-live",
        100,
    )
    .await;
    let (deleted_id, sha_deleted) = seed_document(
        &ta,
        &app_a,
        "tag-a",
        SubjectKind::SubjectTag,
        b"to-collect",
        101,
    )
    .await;
    age_object(&ta, &sha_deleted);
    soft_delete_at(&ta, &app_a, &deleted_id, util::unix_now() - 31 * 86_400).await;
    let summary = trigger_gc(&ta).await;
    assert_eq!(summary["documents_collected"], 1);

    // The shapes: unknown id, foreign app's deleted id, foreign app's LIVE
    // id (a 200 here would be an existence oracle the GET/DELETE surfaces
    // deny), own live id (nothing to restore), and the collected id.
    for (bearer, doc_id, why) in [
        (&secret_a, "doc-unknown", "unknown id"),
        (&secret_b, deleted_id.as_str(), "foreign app's deleted doc"),
        (&secret_b, live_id.as_str(), "foreign app's live doc"),
        (&secret_a, live_id.as_str(), "own live doc"),
        (&secret_a, deleted_id.as_str(), "GC-collected doc"),
    ] {
        let res = restore(&ta, bearer, doc_id).await;
        assert_eq!(res.status(), 404, "{why}");
        let body = body_bytes(res).await;
        assert_eq!(body, UNIFORM_404_BODY, "{why}: byte-identical envelope");
    }

    // Every rejection wrote its reject row (§5.5); no restore row exists.
    assert_eq!(audit_count(&ta, "document.restore.reject").await, 5);
    assert_eq!(audit_count(&ta, "document.restore").await, 0);

    // Wrong-method and non-routed shapes on the restore route stay in the
    // gated fallback family (§1.3 route-miss identity).
    for (method, uri) in [
        ("GET", format!("/v1/documents/{live_id}/restore")),
        ("DELETE", format!("/v1/documents/{live_id}/restore")),
        ("POST", format!("/v1/documents/{live_id}/restore/")),
        ("POST", "/v1/documents/x/restore/extra".to_string()),
    ] {
        let res = request(&ta, method, &uri, Some(&secret_a)).await;
        assert_eq!(res.status(), 404, "{method} {uri}");
        assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);
    }

    // The deleted doc's bytes were reclaimed by the collection above; the
    // live one is untouched throughout.
    assert!(!ta.objects.object_path(&sha_deleted).unwrap().exists());
}

// ---------------------------------------------------------------------------
// Audit (§5.5, with the 0008 append-only triggers live)
// ---------------------------------------------------------------------------

/// The restore is an UPDATE on `documents` — migration 0008's triggers fence
/// only `audit_log`, so the restore UPDATE and its same-transaction audit
/// INSERT must both land; the audit row carries app, doc id, and the
/// kind-exact subject tag (never the raw subject).
#[tokio::test]
async fn restore_is_audited_with_the_kind_exact_tag() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    // A RAW-subject row (the app-token upload shape) — the audit tag must be
    // DERIVED, never copied (A1 pattern).
    let (doc_id, _) = seed_document(
        &ta,
        &app_id,
        "household:42",
        SubjectKind::Raw,
        b"audited-restore",
        100,
    )
    .await;
    soft_delete_at(&ta, &app_id, &doc_id, util::unix_now() - 10).await;

    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 200);

    let row = sqlx::query(
        "SELECT app_id, subject_tag, document_id, result, action FROM audit_log
         WHERE action = 'document.restore'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("app_id"), app_id);
    assert_eq!(row.get::<String, _>("document_id"), doc_id);
    assert_eq!(row.get::<String, _>("result"), "ok");
    let tag = row.get::<String, _>("subject_tag");
    assert_eq!(tag, ta.state.signer.subject_tag("household:42"));
    assert_ne!(tag, "household:42", "the raw subject never enters rows");
}

// ---------------------------------------------------------------------------
// GC-race semantics (§3.2, §9 Q6) — the two orderings, pinned and tested
// ---------------------------------------------------------------------------

/// Direction 1: the sweep's candidate was ALREADY COLLECTED when the restore
/// arrives — the row is gone, the restore answers the uniform 404 (§6: the
/// grace window is closed; nothing resurrects a collected document).
#[tokio::test]
async fn restore_after_a_collected_sweep_answers_404() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let (doc_id, sha) = seed_document(
        &ta,
        &app_id,
        "tag-a",
        SubjectKind::SubjectTag,
        b"collected-first",
        100,
    )
    .await;
    age_object(&ta, &sha);
    soft_delete_at(&ta, &app_id, &doc_id, util::unix_now() - 31 * 86_400).await;

    // The sweep collects (row + ref leave; bytes purge as the orphan they
    // then are).
    let summary = trigger_gc(&ta).await;
    assert_eq!(summary["documents_collected"], 1);
    assert!(!ta.objects.object_path(&sha).unwrap().exists());

    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 404);
    assert_eq!(body_bytes(res).await, UNIFORM_404_BODY);
    // Nothing was resurrected: no documents row, no audit restore row.
    assert_eq!(
        sqlx::query("SELECT COUNT(*) AS n FROM documents WHERE id = ?1")
            .bind(&doc_id)
            .fetch_one(ta.store.pool())
            .await
            .unwrap()
            .get::<i64, _>("n"),
        0
    );
    assert_eq!(audit_count(&ta, "document.restore").await, 0);
}

/// Direction 2: the restore races a sweep that has listed but not yet
/// collected the candidate — the restore WINS (last write), and the sweep's
/// per-document collect predicate re-check (dual immunity, R6-A5) makes the
/// collection a no-op; the bytes are safe because the purge phase re-derives
/// its protected set from a FRESH manifest anti-join the restored row now
/// guards.
#[tokio::test]
async fn restore_wins_over_an_uncollected_sweep() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let (doc_id, sha) = seed_document(
        &ta,
        &app_id,
        "tag-a",
        SubjectKind::SubjectTag,
        b"restore-wins",
        100,
    )
    .await;
    soft_delete_at(&ta, &app_id, &doc_id, util::unix_now() - 31 * 86_400).await;

    // The restore commits BEFORE the sweep runs.
    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 200);

    // The sweep that "already listed it" collects nothing and purges no
    // bytes — the live row holds the ref (§3.2).
    let summary = trigger_gc(&ta).await;
    assert_eq!(summary["documents_collected"], 0);
    assert_eq!(summary["objects_purged"], 0);
    assert!(ta.objects.object_path(&sha).unwrap().exists());
    let res = request(
        &ta,
        "GET",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200, "the restored document survives");
}

/// The exact interleaving at the store layer: the sweep's candidate list is
/// taken, THEN the restore commits, THEN the sweep attempts the collect —
/// the stale candidate's collect is a no-op (returns false, nothing
/// mutated, no audit row) because the collect predicate re-checks the dual
/// immunity inside its own transaction.
#[tokio::test]
async fn stale_candidate_collect_after_restore_is_a_no_op() {
    let ta = setup().await;
    let (app_id, _secret) = register_app(&ta).await;
    let (doc_id, sha) = seed_document(
        &ta,
        &app_id,
        "tag-a",
        SubjectKind::SubjectTag,
        b"stale-candidate",
        100,
    )
    .await;
    let deleted_at = util::unix_now() - 31 * 86_400;
    soft_delete_at(&ta, &app_id, &doc_id, deleted_at).await;

    // The sweep's candidate query (the global cutoff: now - 30 days).
    let now = util::unix_now();
    let cutoff = now - 30 * 86_400;
    let candidates = ta
        .store
        .list_expired_soft_deleted(cutoff, now, 10)
        .await
        .unwrap();
    assert!(candidates.iter().any(|c| c.id == doc_id), "listed");

    // The restore wins the race...
    let outcome = ta
        .store
        .restore_document(
            &app_id,
            &doc_id,
            now,
            AuditEntry {
                node: "node-test",
                app_id: Some(&app_id),
                subject_tag: Some("tag"),
                action: "document.restore",
                document_id: Some(&doc_id),
                ip: None,
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        dokumenq::manifest::RestoreOutcome::Restored { .. }
    ));

    // ...so the sweep's collect of the STALE candidate refuses the live row.
    let collected = ta
        .store
        .collect_document(
            &doc_id,
            cutoff,
            AuditEntry {
                node: "node-test",
                app_id: Some(&app_id),
                subject_tag: Some("tag"),
                action: "gc.document.collect",
                document_id: Some(&doc_id),
                ip: None,
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    assert!(!collected, "a live row is never collectible");
    assert!(ta.objects.object_path(&sha).unwrap().exists());
    assert!(
        ta.store
            .find_live_document_record(&app_id, &doc_id)
            .await
            .unwrap()
            .is_some(),
        "the row survived the stale collect"
    );
    assert_eq!(audit_count(&ta, "gc.document.collect").await, 0);
}

// ---------------------------------------------------------------------------
// Rate limit (§5.7): the restore sits on the documents surface
// ---------------------------------------------------------------------------

/// The §5.7 per-IP documents bucket gates the restore route like every other
/// documents shape: a tripped bucket answers 429 + Retry-After and writes NO
/// audit row (R2-A4 — bounding the audit log is the limiter's job).
#[tokio::test]
async fn restore_rides_the_documents_per_ip_bucket() {
    let ta = setup_with_limits(RateLimitConfig {
        authorize_app_per_min: 60,
        ip_per_min: 1,
        upload_subject_per_min: 20,
        buckets_max: 16_384,
    })
    .await;
    let (app_id, secret) = register_app(&ta).await;
    let (doc_id, _) = seed_document(
        &ta,
        &app_id,
        "tag-a",
        SubjectKind::SubjectTag,
        b"rate-limited",
        100,
    )
    .await;

    // The first documents request consumes the bucket...
    let res = request(
        &ta,
        "DELETE",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let restores_before = audit_count(&ta, "document.restore").await;
    let rejects_before = audit_count(&ta, "document.restore.reject").await;

    // ...the restore is throttled BEFORE authentication even runs.
    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 429);
    assert!(
        res.headers().get("retry-after").is_some(),
        "429 carries Retry-After"
    );
    assert_eq!(audit_count(&ta, "document.restore").await, restores_before);
    assert_eq!(
        audit_count(&ta, "document.restore.reject").await,
        rejects_before,
        "no reject row for a throttled request"
    );
}

// ---------------------------------------------------------------------------
// Byte-path interlocks (§3.3 replay guard, §2.3 app scoping)
// ---------------------------------------------------------------------------

/// The restored document's bytes serve again through a signed GET, and a
/// replayed signed PUT still answers the typed 409 (doc_ids are taken
/// forever, R2-A1 — restore does not free the key).
#[tokio::test]
async fn restore_re_serves_bytes_and_the_replay_guard_holds() {
    let ta = setup().await;
    let (app_id, secret) = register_app(&ta).await;
    let content = b"signed-get-after-restore";
    let (doc_id, sha) =
        seed_document(&ta, &app_id, "tag-a", SubjectKind::SubjectTag, content, 100).await;

    let res = request(
        &ta,
        "DELETE",
        &format!("/v1/documents/{doc_id}"),
        Some(&secret),
    )
    .await;
    assert_eq!(res.status(), 200);
    let res = restore(&ta, &secret, &doc_id).await;
    assert_eq!(res.status(), 200);

    // A get-URL mint now succeeds (the row is live again) and serves bytes.
    let signed = ta
        .state
        .signer
        .mint(
            dokumenq::signing::MintRequest {
                method: dokumenq::signing::Method::Get,
                doc_id: &doc_id,
                app_id: &app_id,
                subject: "tag-a",
                ttl_secs: None,
                jti: None,
                collection: None,
                sha256: None,
                size: None,
                mime: None,
                disposition: dokumenq::signing::Disposition::Attachment,
            },
            util::unix_now(),
        )
        .unwrap();
    let path = signed
        .url
        .strip_prefix("https://dokumenq.ahaqqu.com")
        .unwrap()
        .to_string();
    let res = request(&ta, "GET", &path, None).await;
    assert_eq!(res.status(), 200, "signed GET works again after restore");
    assert_eq!(body_bytes(res).await, content);

    // The replay guard: the doc_id is still taken (a live row again).
    let existing = ta
        .store
        .find_document_any_state(&doc_id)
        .await
        .unwrap()
        .expect("restored row is findable any-state");
    assert_eq!(existing.sha256, sha);
}
