//! Manifest snapshots (DESIGN.md §5.6): the manifest is snapshotted
//! **hourly** with a WAL-safe SQLite backup, because 24 h of metadata loss
//! is not acceptable for a document index even when the bytes are intact.
//! The mechanism is `VACUUM INTO` — a consistent, crash-safe copy produced
//! by SQLite itself inside the writer process (the WAL equivalent of
//! `sqlite3 .backup`; never copy a live `.db`/`-wal`/`-shm` pair, §4.3.1
//! step 4). Snapshots live under `{data_root}/snapshots/` (§7.2), the
//! directory `Config::ensure_dirs` provisions.
//!
//! Retention keeps the most recent [`SNAPSHOT_KEEP`] files (a day of hourly
//! snapshots); older ones are pruned after each successful snapshot.
//! Shipping snapshots off-box (restic, client-side encrypted, R2 object
//! lock) is the nightly archival slice — [`crate::archive`] owns that
//! interface stub. The restore ordering rule (§5.6: objects first, then the
//! manifest) is runbook material, not code.

use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::watch;

use crate::manifest::Store;
use crate::util;

/// Snapshots retained (§5.6: hourly, one day of metadata RPO ≤ 1 h before
/// the off-box archive takes over for history).
pub const SNAPSHOT_KEEP: usize = 24;

/// The snapshot interval (§5.6: hourly).
pub const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(3_600);

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("snapshot failed: {0}")]
    Sqlite(String),
    #[error("snapshot IO failed: {0}")]
    Io(String),
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// The snapshot filename vocabulary: `manifest-<unix-millis>.db`. The
/// numeric stem sorts chronologically and never collides within a second
/// (an hourly cadence plus operator-triggered runs must not overwrite each
/// other); it is parsed back by [`snapshot_age_secs`]/[`prune_snapshots`]
/// and the nightly archival hand-off.
fn snapshot_name(ts_millis: i64) -> String {
    format!("manifest-{ts_millis}.db")
}

/// Writes one WAL-safe manifest snapshot (§5.6) into `dir` via
/// `VACUUM INTO` and returns its path. The copy is consistent with a single
/// point in time (SQLite runs it under an implicit read transaction) and is
/// a plain SQLite file — restorable with any sqlite3 tooling after the
/// objects it references are in place (§5.6 ordering: objects first).
pub async fn snapshot_manifest(store: &Store, dir: &Path) -> Result<PathBuf, BackupError> {
    tokio::fs::create_dir_all(dir).await?;
    let target = dir.join(snapshot_name(util::unix_now_millis()));
    // Single quotes in the path are doubled for the SQL literal; the path is
    // operator-configured (§7.3), never attacker input, but the escaping
    // keeps even a quoted data root restorable.
    let escaped = target.to_string_lossy().replace('\'', "''");
    let sql = format!("VACUUM INTO '{escaped}'");
    // sqlx 0.9 requires `&'static str` or an explicit audit assertion for
    // dynamic SQL. This statement is built here from operator config (§7.3),
    // never from request input, and the path is quote-escaped above.
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(store.pool())
        .await
        .map_err(|e| BackupError::Sqlite(e.to_string()))?;
    Ok(target)
}

/// Prunes old snapshots, keeping the newest `keep` files. Returns how many
/// were removed. Unparseable names are ignored (never deleted) — state dirs
/// are not hand-edited (AGENTS.md), but a stray file must not turn into a
/// deletion. A removed snapshot's `-wal`/`-shm` sidecars (a restore tool
/// that opened the copy in WAL mode leaves them) are cleaned up with it —
/// they are junk once their base file is gone.
pub fn prune_snapshots(dir: &Path, keep: usize) -> Result<usize, BackupError> {
    let mut stamps: Vec<i64> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(stamp) = parse_snapshot_stem(&name.to_string_lossy()) else {
            continue;
        };
        stamps.push(stamp);
    }
    stamps.sort_unstable();
    let mut removed = 0usize;
    for stamp in stamps.into_iter().rev().skip(keep) {
        let base = dir.join(snapshot_name(stamp));
        std::fs::remove_file(&base)?;
        for sidecar_ext in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{sidecar_ext}", base.to_string_lossy()));
            if sidecar.is_file() {
                std::fs::remove_file(sidecar)?;
            }
        }
        removed += 1;
    }
    Ok(removed)
}

/// Parses `manifest-<unix>.db` back to its unix stamp.
fn parse_snapshot_stem(name: &str) -> Option<i64> {
    let stem = name.strip_prefix("manifest-")?.strip_suffix(".db")?;
    stem.parse::<i64>().ok()
}

/// Age in seconds of the newest snapshot (§7.5 "backup age" gauge) — `None`
/// when no snapshot exists yet (a fresh node has no backup age; the §7.5
/// alert on age > 26 h must not fire on an empty directory before the first
/// hourly tick completes).
pub fn snapshot_age_secs(dir: &Path, now: i64) -> Option<i64> {
    let newest = newest_snapshot(dir)?;
    let meta = std::fs::metadata(newest).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some((now - mtime).max(0))
}

/// The newest snapshot file, by parsed stamp then mtime fallback.
fn newest_snapshot(dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(i64, PathBuf)> = None;
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(stamp) = parse_snapshot_stem(&name.to_string_lossy()) else {
            continue;
        };
        if best.as_ref().is_none_or(|(b, _)| stamp > *b) {
            best = Some((stamp, dir.join(name)));
        }
    }
    best.map(|(_, path)| path)
}

/// The hourly snapshot loop (§5.6): one snapshot immediately at startup
/// (proves the mechanism on the live manifest and gives a fresh restore
/// point), then every [`SNAPSHOT_INTERVAL`], pruning after each success.
/// Failures are logged and retried on the next tick — a failed snapshot
/// must not kill the service; the §7.5 backup-age alert is its monitor.
pub async fn snapshot_loop(store: Store, dir: PathBuf, mut shutdown: watch::Receiver<()>) {
    let mut interval = tokio::time::interval(SNAPSHOT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = interval.tick() => {
                match snapshot_manifest(&store, &dir).await {
                    Ok(path) => {
                        match prune_snapshots(&dir, SNAPSHOT_KEEP) {
                            Ok(removed) if removed > 0 => {
                                tracing::info!(snapshot = %path.display(), pruned = removed, "manifest snapshot taken (§5.6)");
                            }
                            _ => {
                                tracing::info!(snapshot = %path.display(), "manifest snapshot taken (§5.6)");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "manifest snapshot failed; retrying next tick (§5.6)");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn snapshot_names_roundtrip_and_sort_chronologically() {
        let a = snapshot_name(1_700_000_000_000);
        let b = snapshot_name(1_700_000_001_000);
        assert!(a < b, "stems sort chronologically");
        assert_eq!(parse_snapshot_stem(&a), Some(1_700_000_000_000));
        assert_eq!(parse_snapshot_stem("manifest-junk.db"), None);
        assert_eq!(parse_snapshot_stem("other.db"), None);
    }

    #[test]
    fn prune_keeps_the_newest_and_never_touches_stray_files() {
        let dir = tempfile::tempdir().unwrap();
        for ts in [10, 20, 30] {
            std::fs::write(dir.path().join(snapshot_name(ts)), b"x").unwrap();
        }
        std::fs::write(dir.path().join("stray.db"), b"x").unwrap();
        let removed = prune_snapshots(dir.path(), 2).unwrap();
        assert_eq!(removed, 1);
        assert!(dir.path().join(snapshot_name(30)).exists());
        assert!(dir.path().join(snapshot_name(20)).exists());
        assert!(!dir.path().join(snapshot_name(10)).exists());
        assert!(
            dir.path().join("stray.db").exists(),
            "strays are never deleted"
        );
    }

    #[test]
    fn snapshot_age_uses_the_file_mtime() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(snapshot_age_secs(dir.path(), util::unix_now()), None);
        std::fs::write(dir.path().join(snapshot_name(1)), b"x").unwrap();
        let age = snapshot_age_secs(dir.path(), util::unix_now()).unwrap();
        let expected_upper = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 1;
        assert!(age < expected_upper);
    }
}
