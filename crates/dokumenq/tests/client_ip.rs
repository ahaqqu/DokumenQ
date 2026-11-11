//! Client-IP keying tests over the §6 HTTP surface (DESIGN.md §2.5.1, §5
//! invariant 10 — the issue #10 contract): behind the loopback-only unit the
//! TCP peer is nginx, so the §5.7 per-IP buckets and the §5.5 audit rows key
//! on the TRUSTED-PROXY client address — the last hop of the configured
//! forwarding header — only when the peer is inside
//! `DOKUMENQ_TRUSTED_PROXY_CIDRS`. Every fallback shape (absent, malformed,
//! oversized, untrusted peer) keys on the TCP peer without panicking, and
//! the admin listener (never proxied, §2.5.2) keeps its pre-#10 behavior:
//! no per-IP gate, no header treatment.
//!
//! Peers are injected per request (a `ConnectInfo` extension) exactly like
//! tests/rate_limits.rs; the deployed shape is one loopback nginx peer whose
//! requests carry distinct clients in the header.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::Request;
use axum::response::Response;
use serde_json::json;
use sqlx::Row;
use tower::ServiceExt;

use dokumenq::client_ip::{ClientIpPolicy, TrustedProxyCidrs};
use dokumenq::config::{AdminToken, Config, RateLimitConfig};
use dokumenq::http::{AppState, admin_router, public_router};
use dokumenq::manifest::Store;
use dokumenq::rate_limit::RateLimiter;
use dokumenq::signing::{Signer, SigningKey};

const ADMIN_TOKEN: &str = "synthetic-admin-token-0123456789abcdef";

struct TestApp {
    app: Router,
    admin: Router,
    store: Store,
    _dir: tempfile::TempDir,
}

async fn setup_with(rate: RateLimitConfig, policy: ClientIpPolicy) -> TestApp {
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
        client_ip: policy,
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
    let state = AppState {
        config: Arc::new(config.clone()),
        store: store.clone(),
        signer: signer.clone(),
        admin_token: AdminToken::from_bytes(ADMIN_TOKEN.as_bytes().to_vec()).unwrap(),
        objects: dokumenq::storage::ObjectStore::new(&data_root),
        limiter,
        metrics: Arc::new(dokumenq::metrics::Metrics::new()),
        disk: dokumenq::metrics::DiskMonitor::new(
            config.data_root.clone(),
            config.disk_watermark_pct,
        ),
    };
    // No MockConnectInfo: peers ride on each request (see module doc).
    TestApp {
        app: public_router(state.clone()),
        admin: admin_router(state),
        store,
        _dir: dir,
    }
}

/// The deployed default: loopback-only trusted proxies, the vhost-
/// overwritten `X-Forwarded-For` (§2.5.1 defaults).
fn default_policy() -> ClientIpPolicy {
    ClientIpPolicy::default()
}

/// An explicitly empty trust list: NO peer is trusted, so the forwarding
/// header is never read anywhere.
fn trust_nothing_policy() -> ClientIpPolicy {
    ClientIpPolicy {
        trusted_proxies: TrustedProxyCidrs::parse("").unwrap(),
        client_ip_header: "x-forwarded-for".parse().unwrap(),
    }
}

/// Sends a byte-surface garbage request reporting `peer` as the client
/// address, optionally carrying a client-supplied `x-forwarded-for` header.
/// Behind the real vhost the header would be overwritten with `$remote_addr`
/// (§7.4) — these tests feed it directly to exercise the resolver's shapes.
async fn get_from(app: &Router, uri: &str, peer: &str, xff: Option<&str>) -> Response {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(xff) = xff {
        builder = builder.header("x-forwarded-for", xff);
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:4242").parse::<SocketAddr>().unwrap(),
    ));
    app.clone().oneshot(req).await.unwrap()
}

async fn register_app(ta: &TestApp, peer: &str, xff: Option<&str>) -> u16 {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/internal/admin/apps")
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("content-type", "application/json");
    if let Some(xff) = xff {
        builder = builder.header("x-forwarded-for", xff);
    }
    let mut req = builder.body(Body::from(json!({}).to_string())).unwrap();
    req.extensions_mut().insert(ConnectInfo(
        format!("{peer}:4242").parse::<SocketAddr>().unwrap(),
    ));
    ta.admin
        .clone()
        .oneshot(req)
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// The `ip` column of the newest `audit_log` row for `action` (§5.5: the
/// audit row carries the client address the request was keyed under).
async fn last_audit_ip(ta: &TestApp, action: &str) -> Option<String> {
    sqlx::query("SELECT ip FROM audit_log WHERE action = ?1 ORDER BY rowid DESC LIMIT 1")
        .bind(action)
        .fetch_one(ta.store.pool())
        .await
        .unwrap()
        .get::<Option<String>, _>("ip")
}

/// §2.5.1 core keying: ONE loopback peer (the nginx hop), distinct clients
/// in the overwritten header — two different XFF values land in DIFFERENT
/// per-IP buckets, the same XFF value shares ONE bucket, and an absent
/// header falls back to its own peer-keyed bucket. Each surface's isolation
/// itself is covered in tests/rate_limits.rs; this is the identity layer.
#[tokio::test]
async fn trusted_peer_keys_buckets_on_the_forwarded_client() {
    let ta = setup_with(
        RateLimitConfig {
            authorize_app_per_min: 1_000,
            ip_per_min: 1,
            upload_subject_per_min: 20,
            buckets_max: 1_024,
        },
        default_policy(),
    )
    .await;

    // Client .7 burns its 1-token byte bucket.
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some("203.0.113.7"))
            .await
            .status(),
        404
    );
    // The SAME forwarded client shares the same bucket: throttled.
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some("203.0.113.7"))
            .await
            .status(),
        429
    );
    // A different forwarded client behind the SAME peer: fresh bucket.
    assert_eq!(
        get_from(
            &ta.app,
            "/v1/o/x?garbage",
            "127.0.0.1",
            Some("198.51.100.9")
        )
        .await
        .status(),
        404
    );
    // No header at all: the peer fallback gets its own bucket.
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", None)
            .await
            .status(),
        404
    );
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", None)
            .await
            .status(),
        429
    );
}

/// §5.10: the forwarding header is never trusted from an untrusted peer.
/// With an empty trust list even loopback is untrusted — two different
/// header values from the same peer collapse into ONE peer-keyed bucket.
#[tokio::test]
async fn untrusted_peer_ignores_the_forwarded_header() {
    let ta = setup_with(
        RateLimitConfig {
            authorize_app_per_min: 1_000,
            ip_per_min: 1,
            upload_subject_per_min: 20,
            buckets_max: 1_024,
        },
        trust_nothing_policy(),
    )
    .await;

    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some("203.0.113.7"))
            .await
            .status(),
        404
    );
    // A different header value, same peer: the header was ignored, so this
    // is the same exhausted peer bucket — 429, not a fresh 404.
    assert_eq!(
        get_from(
            &ta.app,
            "/v1/o/x?garbage",
            "127.0.0.1",
            Some("198.51.100.9")
        )
        .await
        .status(),
        429
    );
}

/// §5.10 (the brief's non-loopback-peer shape): the default trust list is
/// loopback-only, so a request whose TCP peer is a real internet address
/// keys on that peer whatever header it carries.
#[tokio::test]
async fn non_loopback_peer_keys_on_the_peer() {
    let ta = setup_with(
        RateLimitConfig {
            authorize_app_per_min: 1_000,
            ip_per_min: 1,
            upload_subject_per_min: 20,
            buckets_max: 1_024,
        },
        default_policy(),
    )
    .await;

    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "8.8.8.8", Some("203.0.113.7"))
            .await
            .status(),
        404
    );
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "8.8.8.8", Some("198.51.100.9"))
            .await
            .status(),
        429,
        "an untrusted peer's header must not mint a second bucket"
    );
}

/// Malformed and oversized headers fall back to the peer: no panic, no
/// poisoned bucket, and no attacker-shaped string ever becomes a key (only
/// a parsed IP does). A well-formed header from the same peer still gets
/// its own bucket afterwards.
#[tokio::test]
async fn malformed_and_oversized_headers_fall_back_to_the_peer() {
    let ta = setup_with(
        RateLimitConfig {
            authorize_app_per_min: 1_000,
            ip_per_min: 1,
            upload_subject_per_min: 20,
            buckets_max: 1_024,
        },
        default_policy(),
    )
    .await;

    // Malformed: keyed on the peer (1-token bucket consumed).
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some("not-an-ip"))
            .await
            .status(),
        404
    );
    // Oversized (64 KiB of junk — past any sane header bound): same peer
    // bucket, so throttled. Completing at all proves no panic.
    let oversized = "a".repeat(64 * 1024);
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some(&oversized))
            .await
            .status(),
        429
    );
    // The well-formed header keeps working — the garbage never poisoned a
    // forwarded-client bucket.
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some("203.0.113.7"))
            .await
            .status(),
        404
    );
}

/// §2.5.2: the admin listener is never proxied — no per-IP gate runs there
/// and no forwarding header is consulted, so a burst of registrations from
/// one loopback peer (distinct header values, below the public per-IP rate)
/// all succeed: the client-IP contract leaves the admin surface untouched.
#[tokio::test]
async fn admin_listener_is_untouched_by_the_client_ip_contract() {
    let ta = setup_with(
        RateLimitConfig {
            authorize_app_per_min: 1_000,
            ip_per_min: 1,
            upload_subject_per_min: 20,
            buckets_max: 1_024,
        },
        default_policy(),
    )
    .await;

    for (n, xff) in [
        Some("203.0.113.7"),
        Some("198.51.100.9"),
        None,
        Some("203.0.113.7"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            register_app(&ta, "127.0.0.1", xff).await,
            201,
            "admin registration {n} must not be per-IP limited or header-aware"
        );
    }
}

/// §2.5.1/§5.5: the resolved client address feeds the audit rows too — a
/// trusted peer's forwarded client is what the reject row records, and the
/// un-gated fallback (no header) records the peer. One resolution, two
/// consumers (limiter + audit key on the same address).
#[tokio::test]
async fn audit_rows_carry_the_resolved_client_address() {
    let ta = setup_with(
        RateLimitConfig {
            authorize_app_per_min: 1_000,
            ip_per_min: 1_000,
            upload_subject_per_min: 20,
            buckets_max: 1_024,
        },
        default_policy(),
    )
    .await;

    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", Some("203.0.113.7"))
            .await
            .status(),
        404
    );
    assert_eq!(
        get_from(&ta.app, "/v1/o/x?garbage", "127.0.0.1", None)
            .await
            .status(),
        404
    );

    assert_eq!(
        last_audit_ip(&ta, "object.get.reject").await.as_deref(),
        Some("127.0.0.1"),
        "the headerless request audits the TCP peer"
    );
    // Rewind: re-read the earlier row explicitly (same action, two rows).
    let rows: Vec<Option<String>> =
        sqlx::query("SELECT ip FROM audit_log WHERE action = 'object.get.reject' ORDER BY rowid")
            .fetch_all(ta.store.pool())
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get::<Option<String>, _>("ip"))
            .collect();
    assert_eq!(
        rows,
        vec![
            Some("203.0.113.7".to_string()),
            Some("127.0.0.1".to_string())
        ],
        "the forwarded client and the peer are audited as distinct addresses"
    );
}
