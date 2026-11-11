//! §7.5 / §6 ops-surface tests: the admin-listener `/metrics` scrape (token
//! gate, counters, gauges), the `/v1/readyz` disk-watermark readiness, the
//! §7.3 clean-503-above-the-watermark upload refusal, and the §5.6 snapshot
//! mechanism (`VACUUM INTO`, retention, age) + the nightly archival interface
//! stub. Synthetic secret material only, generated in this file (§5.9).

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

use dokumenq::backup;
use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::{NewDocument, Store, SubjectKind};
use dokumenq::metrics::DiskMonitor;
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey};
use dokumenq::storage::ObjectStore;
use dokumenq::util;

struct TestApp {
    store: Store,
    objects: ObjectStore,
    /// One Metrics instance across router rebuilds, so counters accumulate
    /// across the requests the tests make.
    metrics: Arc<dokumenq::metrics::Metrics>,
    /// The test seam the watermark tests flip (integration tests cannot
    /// control the real disk's usage).
    data_root: PathBuf,
    watermark: u32,
    dir: tempfile::TempDir,
}

impl TestApp {
    /// Rebuilds both routers with a fresh AppState carrying the given forced
    /// disk reading (the routers are cheap; the store persists).
    fn routers_with_disk(&self, forced_used_pct: Option<u32>) -> (Router, Router) {
        let state = self.state_with_disk(forced_used_pct);
        let peer = "127.0.0.1:4242".parse::<std::net::SocketAddr>().unwrap();
        (
            public_router(state.clone()).layer(MockConnectInfo(peer)),
            admin_router(state).layer(MockConnectInfo(peer)),
        )
    }

    fn state_with_disk(&self, forced_used_pct: Option<u32>) -> AppState {
        let config = self.config();
        let signer = Signer::new(
            SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            None,
            SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            config.node_id.clone(),
            config.base_url.clone(),
            config.signed_url_ttl_max,
        );
        let mut disk = DiskMonitor::new(self.data_root.clone(), self.watermark);
        disk.forced_used_pct = forced_used_pct;
        AppState {
            config: Arc::new(config),
            store: self.store.clone(),
            signer,
            admin_token: AdminToken::from_bytes(b"synthetic-admin-token-0123456789abcdef".to_vec())
                .unwrap(),
            objects: self.objects.clone(),
            limiter: Arc::new(RateLimiter::new(RateLimitConfig::default())),
            metrics: self.metrics.clone(),
            disk,
        }
    }

    fn config(&self) -> Config {
        Config {
            data_root: self.data_root.clone(),
            node_id: "node-test".into(),
            registry_path: self.data_root.join("config").join("registry.json"),
            signing_secret_file: self
                .data_root
                .join("config")
                .join("secrets")
                .join("signing.key"),
            admin_token_file: self
                .data_root
                .join("config")
                .join("secrets")
                .join("admin.token"),
            base_url: "https://dokumenq.ahaqqu.com".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            admin_listen_addr: "127.0.0.1:8081".parse().unwrap(),
            role: dokumenq::config::Role::ControlData,
            max_upload_bytes_ceiling: 100 * 1024 * 1024,
            disk_watermark_pct: self.watermark,
            at_rest_attestation_file: None,
            signing_key_previous_file: None,
            subject_tag_key_file: None,
            max_upload_bytes_default: 1_000,
            signed_url_ttl_max: 300,
            gc_grace_days: 30,
            log_level: "info".into(),
            rate_limits: RateLimitConfig::default(),
            client_ip: Default::default(),
        }
    }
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
    let objects = ObjectStore::new(&data_root);
    TestApp {
        store,
        objects,
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        data_root,
        watermark: 90,
        dir,
    }
}

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

async fn send(router: &Router, req: Request<Body>) -> Response {
    router.clone().oneshot(req).await.unwrap()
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

/// Seeds a document + object through the sanctioned store APIs.
async fn seed_document(ta: &TestApp, app_id: &str, doc_id: &str, payload: &[u8]) {
    let mut writer = ta.objects.writer(1_000).await.unwrap();
    writer.write(payload).await.unwrap();
    let stored = writer.finish().await.unwrap();
    ta.store
        .record_upload(
            NewDocument {
                id: doc_id,
                app_id,
                collection: Some("ops"),
                owner_subject: "seedtag",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "seed.bin",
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

// ---------------------------------------------------------------------------
// /metrics (§6, §7.5)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn metrics_requires_the_admin_token_and_the_right_method() {
    let ta = setup().await;
    let (app, admin) = ta.routers_with_disk(None);

    // No token → the typed 401.
    let res = send(
        &admin,
        Request::builder()
            .method("GET")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 401);

    // A method probe answers the loopback 405 with Allow: GET (the admin
    // surface's R6-A4 discipline), never a bare 200.
    let res = send(
        &admin,
        Request::builder()
            .method("POST")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 405);
    assert_eq!(res.headers().get("allow").unwrap(), "GET");

    // With the token → Prometheus text.
    let res = send(
        &admin,
        Request::builder()
            .method("GET")
            .uri("/metrics")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 200);
    assert!(
        res.headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/plain"),
        "the §6 Prometheus text exposition"
    );

    // The public listener knows nothing about /metrics: uniform 404 (§2.5.2).
    let res = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/metrics")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 404);
    let _ = ta.dir.keep(); // keep the tempdir alive to the end of the test
}

#[tokio::test]
async fn metrics_counters_reflect_requests_and_gauges_reflect_state() {
    let ta = setup().await;
    let (app, _admin) = ta.routers_with_disk(None);

    // Some traffic: a healthz probe (counted on the health surface) and a
    // route miss (other surface, 404 class).
    let res = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/v1/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 200);
    let res = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/nope")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 404);

    seed_document(&ta, "app-metrics", "doc-metrics", b"metrics bytes").await;

    let (_app, admin) = ta.routers_with_disk(None);
    let res = send(
        &admin,
        Request::builder()
            .method("GET")
            .uri("/metrics")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let body =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("dokumenq_requests_total{surface=\"health\"} 1"));
    assert!(body.contains("dokumenq_requests_total{surface=\"other\"} 1"));
    assert!(body.contains("dokumenq_response_status_total{class=\"2xx\"} 1"));
    assert!(body.contains("dokumenq_response_status_total{class=\"4xx\"} 1"));
    // Gauges: audit rows (the seed's object.put row) and manifest size.
    assert!(body.contains("dokumenq_audit_rows 1"));
    // The manifest gauge covers db + WAL sidecar, so the parsed value must
    // be at least the db file itself (sizes may drift between read and
    // scrape — WAL writes happen live).
    let manifest_line = body
        .lines()
        .find(|l| l.starts_with("dokumenq_manifest_bytes "))
        .expect("the manifest gauge renders");
    let gauge: u64 = manifest_line
        .split_whitespace()
        .last()
        .unwrap()
        .parse()
        .unwrap();
    let db_bytes: u64 = std::fs::metadata(ta.data_root.join("manifest/dokumenq.db"))
        .unwrap()
        .len();
    assert!(gauge >= db_bytes && gauge > 0);
    // Disk gauges (real tempdir filesystem — the series must exist).
    assert!(
        body.contains("dokumenq_disk_used_percent{watermark=\"90\"}"),
        "the §7.3 watermark input is exposed"
    );
    assert!(body.contains("dokumenq_disk_bytes{kind=\"total\"}"));
    let _ = ta.dir.keep();
}

// ---------------------------------------------------------------------------
// /v1/readyz + the §7.3 watermark
// ---------------------------------------------------------------------------

#[tokio::test]
async fn readyz_reports_the_disk_watermark_and_flips_above_it() {
    let ta = setup().await;
    let (app, _) = ta.routers_with_disk(None);
    let res = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/v1/readyz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        res.status(),
        200,
        "a real tempdir is below the 90% watermark"
    );
    let body = body_json(res).await;
    assert_eq!(body["checks"]["manifest"], json!(true));
    assert_eq!(body["checks"]["data_root"], json!(true));
    assert_eq!(body["checks"]["disk"], json!(true));
    assert_eq!(body["disk"]["watermark_pct"], json!(90));

    // Force the used-% past the watermark → readiness flips (§7.3).
    let (app, _) = ta.routers_with_disk(Some(90));
    let res = send(
        &app,
        Request::builder()
            .method("GET")
            .uri("/v1/readyz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), 503);
    let body = body_json(res).await;
    assert_eq!(body["checks"]["disk"], json!(false));
    assert_eq!(body["disk"]["used_pct"], json!(90));
    let _ = ta.dir.keep();
}

#[tokio::test]
async fn uploads_above_the_watermark_answer_the_clean_503() {
    let ta = setup().await;
    let (app, secret_router) = {
        let state = ta.state_with_disk(Some(90));
        let peer = "127.0.0.1:4242".parse::<std::net::SocketAddr>().unwrap();
        let app = public_router(state.clone()).layer(MockConnectInfo(peer));
        // A pre-registered app token for the multipart surface: register
        // through the admin router BEFORE the forced watermark (the admin
        // surface shares the state, not the disk refusal).
        let admin = admin_router(state).layer(MockConnectInfo(peer));
        let res = send(
            &admin,
            Request::builder()
                .method("POST")
                .uri("/v1/internal/admin/apps")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({}).to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(res.status(), 201);
        let body = body_json(res).await;
        (app, body["secret"].as_str().unwrap().to_string())
    };

    seed_document(&ta, "app-wm", "doc-wm", b"watermark bytes").await;
    let (app_read, _) = ta.routers_with_disk(Some(90));
    let _ = app_read;

    // App-token multipart upload → 503 before any body work, with its §5.5
    // row (§7.5: a full disk is a clean 503 with an audit row).
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(
        b"--bq\r\ncontent-disposition: form-data; name=\"subject\"\r\n\r\nhousehold:9\r\n",
    );
    body.extend_from_slice(b"--bq\r\ncontent-disposition: form-data; name=\"file\"; filename=\"j.jpg\"\r\ncontent-type: image/jpeg\r\n\r\n");
    body.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4]);
    body.extend_from_slice(b"\r\n--bq--\r\n");
    let req = Request::builder()
        .method("PUT")
        .uri("/v1/documents")
        .header("authorization", format!("Bearer {secret_router}"))
        .header("content-type", "multipart/form-data; boundary=bq")
        .body(Body::from(body))
        .unwrap();
    let res = send(&app, req).await;
    assert_eq!(res.status(), 503);
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'document.upload.reject'
         AND result = 'disk_over_watermark'",
    )
    .fetch_one(ta.store.pool())
    .await
    .unwrap();
    assert_eq!(row.0, 1, "the clean 503 carries its audit row");
    let _ = ta.dir.keep();
}

// ---------------------------------------------------------------------------
// §5.6 snapshots + the nightly archival interface stub
// ---------------------------------------------------------------------------

#[tokio::test]
async fn snapshot_manifest_produces_a_restorable_copy_and_prunes() {
    let ta = setup().await;
    seed_document(&ta, "app-bak", "doc-bak", b"backup bytes").await;

    let snapshots = ta.config().snapshots_dir();
    let path = backup::snapshot_manifest(&ta.store, &snapshots)
        .await
        .unwrap();
    assert!(path.is_file());

    // The copy opens as a standalone SQLite file with the live schema and
    // rows (objects-first restore ordering is the runbook's rule; the copy
    // itself must be a complete manifest).
    let copy = Store::open(&path, 1).await.unwrap();
    let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM documents")
        .fetch_one(copy.pool())
        .await
        .unwrap();
    assert_eq!(row.0, 1);

    // Retention: writing SNAPSHOT_KEEP + 2 more prunes the oldest.
    for _ in 0..(backup::SNAPSHOT_KEEP + 2) {
        backup::snapshot_manifest(&ta.store, &snapshots)
            .await
            .unwrap();
    }
    backup::prune_snapshots(&snapshots, backup::SNAPSHOT_KEEP).unwrap();
    let kept = std::fs::read_dir(&snapshots).unwrap().count();
    assert_eq!(kept, backup::SNAPSHOT_KEEP);

    // The age gauge reads the newest file.
    let age = backup::snapshot_age_secs(&snapshots, util::unix_now());
    assert!(age.is_some_and(|a| a < 3600), "a fresh snapshot is young");
    let _ = ta.dir.keep();
}

#[tokio::test]
async fn the_nightly_archival_stub_hands_over_the_newest_snapshot() {
    let ta = setup().await;
    let snapshots = ta.config().snapshots_dir();
    backup::snapshot_manifest(&ta.store, &snapshots)
        .await
        .unwrap();
    backup::snapshot_manifest(&ta.store, &snapshots)
        .await
        .unwrap();

    // The M1 target is Unconfigured: it accepts the newest snapshot and the
    // pass completes (the loop's only credential-free behavior).
    let archived =
        dokumenq::archive::run_nightly_once(&snapshots, &dokumenq::archive::Unconfigured)
            .await
            .unwrap()
            .expect("a snapshot existed to hand over");
    assert!(archived.is_file());
    let _ = ta.dir.keep();
}
