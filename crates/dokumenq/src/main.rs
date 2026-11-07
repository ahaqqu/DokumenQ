//! DokumenQ service entrypoint: load config (fail-fast), load secrets from
//! their root-owned files (§5.9), ensure the state layout (§7.2), open the
//! manifest (§3.2), start the §5.6 hourly snapshot + nightly archival loops,
//! serve (§6). Restart-safe by construction: state is on disk, nothing in
//! RAM matters (§7.1).

use std::path::PathBuf;
use std::sync::Arc;

use dokumenq::config::{self, Config};
use dokumenq::http::{self, AppState};
use dokumenq::rate_limit::RateLimiter;
use dokumenq::{archive, backup, manifest, metrics, signing, storage};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    init_tracing(&config.log_level);

    let secrets = config::Secrets::load(&config)?;
    config.ensure_dirs()?;
    let store = manifest::Store::open(&config.manifest_db_path(), 8).await?;
    let objects = storage::ObjectStore::new(&config.data_root);

    // §3.3 temp sweep at startup: abandoned `.part` uploads (crash, client
    // disconnect, SIGKILL) older than 1 h are removed — the GC listing
    // skips tmp/ by design, so this is the only reclamation path. Failures
    // are logged, never fatal: a wedged tmp file must not keep the service
    // down (the next sweep — GC or restart — retries).
    match objects
        .sweep_temp_files(storage::TEMP_PART_MAX_AGE_SECS)
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            removed = n,
            "startup temp sweep removed abandoned .part uploads (§3.3)"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "startup temp sweep failed; the GC sweep will retry (§3.3)")
        }
    }

    if config.subject_tag_key_file.is_none() {
        // §5.12/§7.3: the single-node fallback derives audit subject tags
        // from the signing key. Signing-key rotation then rewrites audit
        // identity — warn until DOKUMENQ_SUBJECT_TAG_KEY_FILE is provisioned.
        tracing::warn!(
            "DOKUMENQ_SUBJECT_TAG_KEY_FILE is unset: subject tags derive from the signing key;              signing-key rotation will rewrite audit identity until a separate key is provisioned"
        );
    }
    let signer = signing::Signer::new(
        secrets.signing_key,
        secrets.signing_key_previous,
        secrets.subject_tag_key,
        config.node_id.clone(),
        config.base_url.clone(),
        config.signed_url_ttl_max,
    );

    // One shutdown signal for everything: the listeners (§6 serve) and the
    // §5.6 maintenance loops. SIGTERM sends on the watch; each task drains
    // on its own receiver.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());

    // §5.6: hourly WAL-safe manifest snapshots (metadata RPO ≤ 1 h) and the
    // nightly archival interface stub (no credentials in M1 — the concrete
    // restic/R2 target is the ops slice; §5.9 keeps secrets out of here).
    let snapshots_dir: PathBuf = config.snapshots_dir();
    let disk = metrics::DiskMonitor::new(config.data_root.clone(), config.disk_watermark_pct);
    let metrics_state = Arc::new(metrics::Metrics::new());
    tokio::spawn(backup::snapshot_loop(
        store.clone(),
        snapshots_dir.clone(),
        shutdown_rx.clone(),
    ));
    tokio::spawn(archive::nightly_loop(
        snapshots_dir,
        archive::Unconfigured,
        shutdown_rx.clone(),
    ));
    let serve_shutdown = {
        let mut shutdown = shutdown_rx.clone();
        async move {
            shutdown.changed().await.ok();
        }
    };
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(());
    });

    let state = AppState {
        limiter: Arc::new(RateLimiter::new(config.rate_limits)),
        config: Arc::new(config),
        store,
        signer,
        admin_token: secrets.admin_token,
        objects,
        metrics: metrics_state,
        disk,
    };

    http::serve(state, serve_shutdown).await?;
    Ok(())
}

fn init_tracing(log_level: &str) {
    // Config::load validated this filter fail-fast (§7.3) — a bogus
    // DOKUMENQ_LOG_LEVEL never gets here, so there is no silent fallback.
    let filter = tracing_subscriber::EnvFilter::try_new(log_level)
        .expect("log filter validated by Config::load");
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// SIGTERM (systemd stops) and SIGINT (Ctrl-C) both drain gracefully (§7.1).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
