//! Nightly archival interface (DESIGN.md §5.6): objects and the manifest
//! snapshots go off-box nightly — restic, client-side encrypted, to R2 with
//! an object-lock/immutability policy, retention ~30 daily / 12 monthly.
//!
//! **M1 ships the interface and the scheduling slot only.** The concrete
//! target (restic/R2 credentials, object-lock policy) is an operator
//! provision in M2 — this module never holds credentials, never talks to
//! the network, and its default target ([`Unconfigured`]) only logs. The
//! trait is the seam: a future `restic` target implements
//! [`ArchiveTarget::archive_snapshot`] and the loop wires it in unchanged.
//! The restore runbook (executed once before MVP sign-off, §5.6/§11) lives
//! with the ops slices, not here.

use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::watch;

use crate::util;

/// The nightly interval (§5.6: nightly).
pub const NIGHTLY_INTERVAL: Duration = Duration::from_secs(86_400);

/// One archival failure (logged by the loop, never fatal — the next night
/// retries; the §7.5 backup-age alert is the monitor).
#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("archival target failed: {0}")]
    Target(String),
    #[error("archival IO failed: {0}")]
    Io(String),
}

impl From<std::io::Error> for ArchiveError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// One off-box archival target (§5.6). The implementation owns its own
/// credentials — they never enter config or this repo (§5.9 discipline);
/// M1's only implementation is [`Unconfigured`].
pub trait ArchiveTarget: Send + Sync + 'static {
    /// Stable target name for logs/metrics.
    fn name(&self) -> &str;

    /// Archives one WAL-safe manifest snapshot (§5.6). Objects' nightly
    /// off-box copy is the same target's job at the volume level (restic on
    /// the data root) — this call is the manifest-snapshot hook the loop
    /// drives; the runbook binds the two.
    fn archive_snapshot(
        &self,
        snapshot: &Path,
    ) -> impl std::future::Future<Output = Result<(), ArchiveError>> + Send;
}

/// The M1 target: archival is provisioned but not wired (§5.6 deferral
/// recorded in the PR body's done-vs-deferred list). Every nightly tick
/// logs once and succeeds — the loop stays healthy, the age metric stays
/// meaningful, and the §7.5 backup-age alert is the only thing that would
/// fire on a real gap.
pub struct Unconfigured;

impl ArchiveTarget for Unconfigured {
    fn name(&self) -> &str {
        "unconfigured"
    }

    async fn archive_snapshot(&self, _snapshot: &Path) -> Result<(), ArchiveError> {
        tracing::info!(
            target = "unconfigured",
            "nightly archival target not configured (M1 interface stub, §5.6);             snapshots remain local under the data root until the restic/R2 target lands"
        );
        Ok(())
    }
}

/// One nightly pass: hand the newest local snapshot to the target. Returns
/// the archived path (for the loop's log line); `None` when no snapshot
/// exists yet.
pub async fn run_nightly_once(
    snapshots_dir: &Path,
    target: &impl ArchiveTarget,
) -> Result<Option<PathBuf>, ArchiveError> {
    let Some(snapshot) = newest_local_snapshot(snapshots_dir) else {
        tracing::info!(target = target.name(), "no snapshot to archive yet");
        return Ok(None);
    };
    target
        .archive_snapshot(&snapshot)
        .await
        .map_err(|e| ArchiveError::Target(e.to_string()))?;
    Ok(Some(snapshot))
}

/// The newest snapshot in the local snapshot directory (the same vocabulary
/// [`crate::backup`] writes: `manifest-<unix>.db`).
fn newest_local_snapshot(dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(i64, PathBuf)> = None;
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(stamp) = parse_stem(&name.to_string_lossy()) else {
            continue;
        };
        if best.as_ref().is_none_or(|(b, _)| stamp > *b) {
            best = Some((stamp, dir.join(name)));
        }
    }
    best.map(|(_, path)| path)
}

/// Parses `manifest-<unix>.db` back to its unix stamp (mirrors
/// [`crate::backup`]'s filename vocabulary).
fn parse_stem(name: &str) -> Option<i64> {
    let stem = name.strip_prefix("manifest-")?.strip_suffix(".db")?;
    stem.parse::<i64>().ok()
}

/// The nightly archival loop (§5.6): every [`NIGHTLY_INTERVAL`], archive the
/// newest snapshot through the target. Failures log and retry the next
/// night. Shutdown-aware.
pub async fn nightly_loop(
    snapshots_dir: PathBuf,
    target: impl ArchiveTarget,
    mut shutdown: watch::Receiver<()>,
) {
    let mut interval = tokio::time::interval(NIGHTLY_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = interval.tick() => {
                match run_nightly_once(&snapshots_dir, &target).await {
                    Ok(Some(path)) => {
                        tracing::info!(target = target.name(), snapshot = %path.display(), ts = util::unix_now(), "nightly archival pass complete (§5.6)");
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "nightly archival failed; retrying next tick (§5.6)");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_local_snapshot_picks_the_latest_stamp() {
        let dir = tempfile::tempdir().unwrap();
        assert!(newest_local_snapshot(dir.path()).is_none());
        std::fs::write(dir.path().join("manifest-10.db"), b"x").unwrap();
        std::fs::write(dir.path().join("manifest-20.db"), b"x").unwrap();
        std::fs::write(dir.path().join("stray.db"), b"x").unwrap();
        let newest = newest_local_snapshot(dir.path()).unwrap();
        assert!(newest.ends_with("manifest-20.db"));
    }

    #[tokio::test]
    async fn unconfigured_target_accepts_a_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("manifest-10.db"), b"x").unwrap();
        let archived = run_nightly_once(dir.path(), &Unconfigured)
            .await
            .unwrap()
            .expect("the snapshot was picked");
        assert!(archived.ends_with("manifest-10.db"));
    }
}
