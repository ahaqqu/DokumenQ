//! DokumenQ service entrypoint: load config (fail-fast), load secrets from
//! their root-owned files (§5.9), ensure the state layout (§7.2), open the
//! manifest (§3.2), serve (§6). Restart-safe by construction: state is on
//! disk, nothing in RAM matters (§7.1).

use std::sync::Arc;

use dokumenq::config::{self, Config};
use dokumenq::http::{self, AppState};
use dokumenq::rate_limit::RateLimiter;
use dokumenq::{manifest, signing, storage};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    init_tracing(&config.log_level);

    let secrets = config::Secrets::load(&config)?;
    config.ensure_dirs()?;
    let store = manifest::Store::open(&config.manifest_db_path(), 8).await?;
    let objects = storage::ObjectStore::new(&config.data_root);

    let signer = signing::Signer::new(
        secrets.signing_key,
        config.node_id.clone(),
        config.base_url.clone(),
        config.signed_url_ttl_max,
    );
    let state = AppState {
        limiter: Arc::new(RateLimiter::new(config.rate_limits)),
        config: Arc::new(config),
        store,
        signer,
        admin_token: secrets.admin_token,
        objects,
    };

    http::serve(state, shutdown_signal()).await?;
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
