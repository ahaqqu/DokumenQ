//! Garbage collection (DESIGN.md §3.2 refcounted GC, §9 Q6 owner decision,
//! §7.3 `DOKUMENQ_GC_GRACE_DAYS`): the sweep that turns soft deletes into
//! reclaimed bytes, plus the §6 internal/admin trigger endpoint.
//!
//! Semantics (§6, §9 Q6): `DELETE /v1/documents/{id}` soft-deletes by
//! setting `deleted_at`; the grace window (default 30 days, the owner's Q6
//! decision) is anchored on that timestamp — a document is collectible
//! exactly when `deleted_at <= now - grace`. Collection is a hard delete:
//! the `object_refs` row, any `read_grants` rows, and the `documents` row
//! leave in ONE transaction with the §5.5 audit row (§6 pins "audit row
//! written in the same transaction; audit outlives the document" for
//! DELETE — applied here where the document row itself is removed; §3.2
//! gives audit_log no FK precisely because its rows outlive documents).
//! Live documents are never touched: [`crate::manifest::Store::collect_document`]
//! refuses rows with `deleted_at IS NULL` (the immunity predicate), and the
//! candidate query only sees soft-deleted rows.
//!
//! Byte reclamation (§3.2: "refcounted GC") is a separate, later phase keyed
//! on the content-addressed store itself: every object on disk (§3.1) whose
//! sha is referenced by NEITHER `object_refs` NOR `documents` is an orphan
//! and is unlinked — after refs drop, a collected document's bytes are
//! simply orphans of this same rule, so one pass serves both. Ordering is
//! the crash-safety core (refs-without-bytes is the one corrupt direction —
//! the byte path answers it with a hard 500, "object missing"):
//!
//! 1. refs/documents rows drop first (transactional, audited);
//! 2. bytes are unlinked only afterwards, against a FRESH anti-join of the
//!    storage listing vs the manifest, so anything that gained a reference
//!    between the two phases is protected;
//! 3. a fresh-stat mtime stability guard (1 h) keeps an in-flight publish
//!    (rename → record_upload) from losing its bytes to a purge: a publish
//!    that renamed before the listing reports fresh mtime and is skipped
//!    this run; the §5.5 gate row commits BEFORE the stat (R6-A2 — the
//!    awaited DB write must never sit between the stat and the unlink), so
//!    the only unprotected span is stat → guard → unlink with no awaited op
//!    in it; it opens solely for a sha that is BOTH unreferenced for 30+
//!    days AND concurrently re-published in that instant.
//!
//! The other direction is benign by design (§3.1): bytes without refs are
//! content-addressed orphans — collectable here, never a corruption.
//!
//! Bounds (§7.3 has one GC knob, the grace window): the sweep is bounded per
//! run — max documents collected, max objects examined, max objects/bytes
//! purged — and reports what remains so the operator can re-trigger; every
//! step is idempotent (re-runs collect nothing twice) and deterministically
//! ordered, so a huge backlog unwinds across runs without wedging the node.
//!
//! Trigger (§6 admin & ops surface, §5.8): `POST /v1/internal/admin/gc`,
//! admin-token gated and private-interface gated in-process (the
//! [`register_app`](crate::http::register_app) pattern) — deliberately NOT
//! rate-limited (§5.7 enumerates the app-facing surfaces only) and with no
//! in-process cadence (§7.3 names no GC schedule knob; an operator-triggered
//! sweep is the systemd single-node MVP posture).
//!
//! Audit (§5.5): per-document collections commit their `gc.document.collect`
//! row in the same transaction (fail-closed, mirroring §6 DELETE); per-object
//! purges commit their `gc.object.purge` gate row BEFORE the stat
//! (fail-closed — a purge never happens unaudited), naming the sha in the
//! `detail` column (migration 0004, R6-A3) with result `purging`; a
//! best-effort outcome row (`ok` / `not_found` / `deferred` / `error`)
//! follows the unlink, so the trail answers "which bytes were attempted,
//! when, and what happened" — a crash between the two rows leaves the
//! attempted `purging` row, which is the documented contract; each run
//! appends a best-effort `gc.sweep` summary row. Subject correlation follows
//! the A1 kind-exact derivation ([`super::audit_subject_tag_for`]) — raw
//! subjects never enter rows.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use super::audit_subject_tag_for;
use crate::app_auth::bearer;
use crate::audit::{RequestCtx, audit_best_effort};
use crate::error::ApiError;
use crate::http::{AppState, private_interface};
use crate::manifest::{AuditEntry, StoreError};
use crate::util;

/// Per-run bound on hard-deleted documents (§9 Q6 backlog unwinds across
/// runs; the summary reports what remains).
const DEFAULT_MAX_DOCUMENTS: usize = 500;
/// Per-run bound on objects examined in the storage listing (the walk stops
/// here; a node beyond this needs re-triggered runs).
const DEFAULT_MAX_EXAMINE_OBJECTS: usize = 50_000;
/// Per-run bound on unlinks (the wedge guard for purge storms).
const DEFAULT_MAX_PURGE_OBJECTS: usize = 2_000;
/// Per-run bound on reclaimed bytes (the wedge guard the task pins: max
/// documents / max bytes per run).
const DEFAULT_MAX_PURGE_BYTES: u64 = 256 * 1024 * 1024;
/// An object younger than this is never purged, however unreferenced (the
/// in-flight-publish guard above: rename → record_upload is normally
/// sub-second, bounded by the manifest's busy timeout — an hour is a wide
/// margin against lock contention and clock skew).
const PURGE_STABILITY_SECS: i64 = 3_600;

/// Sweep bounds (per run). Production runs use [`GcBounds::default`] (the
/// named constants above); tests shrink them to exercise truncation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GcBounds {
    pub max_documents: usize,
    pub max_examine_objects: usize,
    pub max_purge_objects: usize,
    pub max_purge_bytes: u64,
}

impl Default for GcBounds {
    fn default() -> Self {
        Self {
            max_documents: DEFAULT_MAX_DOCUMENTS,
            max_examine_objects: DEFAULT_MAX_EXAMINE_OBJECTS,
            max_purge_objects: DEFAULT_MAX_PURGE_OBJECTS,
            max_purge_bytes: DEFAULT_MAX_PURGE_BYTES,
        }
    }
}

/// One sweep's outcome — the operator-facing summary and the truncation
/// flags that say "re-trigger to continue".
#[derive(Debug, Default, Serialize)]
pub(crate) struct GcSummary {
    pub documents_collected: u64,
    pub objects_purged: u64,
    pub bytes_freed: u64,
    /// Expired quota reservations released by this run (§3.2 GC release of
    /// the §2.3 A7 leases — uploads that never completed).
    pub reservations_reaped: u64,
    /// Abandoned `.part` uploads removed by the §3.3 temp sweep.
    pub temp_parts_removed: usize,
    /// Soft-deleted documents past the grace window still queued (the
    /// document bound truncated this run).
    pub documents_remaining: bool,
    /// The storage listing or the purge bounds truncated this run.
    pub objects_truncated: bool,
    /// Orphans skipped by the mtime stability guard — they collect on a
    /// later run, never lost.
    pub skipped_fresh: u64,
}

/// Grace-window cutoff (§9 Q6, §7.3): the anchor is `deleted_at` — a
/// document is collectible exactly when `deleted_at <= cutoff`.
fn grace_cutoff(now: i64, grace_days: u32) -> i64 {
    now - i64::from(grace_days) * 86_400
}

/// Runs one bounded, idempotent GC sweep. `now` is injected so the grace
/// window is deterministic in tests; `ctx` carries the trigger's loopback
/// address for the §5.5 rows (request_id: background sweeps have none).
pub(crate) async fn run_sweep(
    state: &AppState,
    now: i64,
    ctx: &RequestCtx,
    bounds: GcBounds,
) -> Result<GcSummary, ApiError> {
    let cutoff = grace_cutoff(now, state.config.gc_grace_days);
    tracing::info!(
        node = %state.config.node_id,
        cutoff,
        "gc sweep starting (§3.2 refcounted GC, §9 Q6 grace window)"
    );

    // Phase 0 — quota lease release (§3.2: GC releases the §2.3 A7
    // reservations): expired leases from uploads that never completed are
    // reaped so the quota headroom they held returns. Bounded by the table
    // (in-flight uploads only); the reserve/commit paths reap opportunistically
    // too, so a missed sweep never leaks headroom for long.
    let reservations_reaped = state.store.reap_expired_reservations(now).await?;

    // §3.3 temp sweep: the same rule the startup sweep enforces, folded into
    // the sweep so a long-lived process converges without a restart. Failures
    // are logged, never fatal (the next sweep retries).
    let temp_parts_removed = match state
        .objects
        .sweep_temp_files(crate::storage::TEMP_PART_MAX_AGE_SECS)
        .await
    {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, "gc temp sweep failed; retrying next run (§3.3)");
            0
        }
    };

    // Phase 1 — document collection: refs/grants/document rows drop in one
    // audited transaction per document, oldest deletion first, bounded.
    let mut collected: usize = 0;
    loop {
        let budget = bounds.max_documents.saturating_sub(collected);
        if budget == 0 {
            break;
        }
        let batch = state
            .store
            .list_expired_soft_deleted(cutoff, now, budget as i64)
            .await?;
        if batch.is_empty() {
            break;
        }
        let mut progress = 0usize;
        for candidate in &batch {
            // §5.5 A1: the audit row correlates by the kind-exact derived
            // tag, never the raw subject.
            let subject_tag = audit_subject_tag_for(
                &state.signer,
                &candidate.subject_kind,
                &candidate.owner_subject,
            );
            // §3.2/§9.1.9: each candidate's cutoff is ITS app's effective
            // grace anchor — the per-app override wins, the global window
            // otherwise. The collect predicate re-checks the same anchor
            // (per-candidate, the dual-immunity invariant holds per row).
            let candidate_cutoff = match candidate.gc_grace_days {
                Some(days) => now - days.saturating_mul(86_400),
                None => cutoff,
            };
            let ok = state
                .store
                .collect_document(
                    &candidate.id,
                    candidate_cutoff,
                    AuditEntry {
                        node: &state.config.node_id,
                        app_id: Some(&candidate.app_id),
                        subject_tag: Some(&subject_tag),
                        action: "gc.document.collect",
                        document_id: Some(&candidate.id),
                        ip: ctx.ip.as_deref(),
                        request_id: None,
                        result: "ok",
                        detail: None,
                    },
                )
                .await?;
            if ok {
                progress += 1;
            } else {
                // The candidate vanished between the query and the delete
                // (a concurrent sweep won). Nothing mutated, nothing audited.
                tracing::debug!(doc_id = %candidate.id, "gc candidate already collected");
            }
        }
        collected += progress;
        if progress == 0 {
            break;
        }
    }

    // Phase 2 — byte reclamation: the listing is taken AFTER phase 1's
    // commits, and the protected set is re-derived from the CURRENT manifest
    // (the fresh anti-join), so anything that gained a reference in the
    // meantime — including an in-flight upload's just-committed rows — is
    // never purged.
    let listed = state
        .objects
        .list_objects(bounds.max_examine_objects.saturating_add(1))
        .await?;
    let mut objects_truncated = listed.len() > bounds.max_examine_objects;
    let shas: Vec<String> = listed.into_iter().map(|o| o.sha256).collect();
    let candidates = state.store.unreferenced_objects(&shas).await?;

    let purge_cutoff = now.saturating_sub(PURGE_STABILITY_SECS);
    let purge_cutoff_time = UNIX_EPOCH + Duration::from_secs(purge_cutoff.max(0) as u64);

    let mut purged: u64 = 0;
    let mut bytes_freed: u64 = 0;
    let mut skipped_fresh: u64 = 0;

    for sha in candidates {
        if purged >= bounds.max_purge_objects as u64 || bytes_freed >= bounds.max_purge_bytes {
            objects_truncated = true;
            break;
        }
        match purge_candidate(state, &sha, purge_cutoff_time, ctx.ip.as_deref()).await? {
            PurgeOutcome::Purged(size) => {
                purged += 1;
                bytes_freed += size;
            }
            // Vanished before the purge could touch it, or the unlink
            // failed — nothing counted either way; a failed unlink leaves
            // the bytes collectable for a later run.
            PurgeOutcome::Missing | PurgeOutcome::Failed => {}
            // The mtime stability guard deferred it (in-flight publish) —
            // it collects on a later run, never lost.
            PurgeOutcome::Deferred => skipped_fresh += 1,
        }
    }

    let documents_remaining = state.store.count_expired_soft_deleted(cutoff, now).await? > 0;
    let summary = GcSummary {
        documents_collected: collected as u64,
        objects_purged: purged,
        bytes_freed,
        reservations_reaped,
        temp_parts_removed,
        documents_remaining,
        objects_truncated,
        skipped_fresh,
    };
    tracing::info!(
        documents_collected = summary.documents_collected,
        objects_purged = summary.objects_purged,
        bytes_freed = summary.bytes_freed,
        "gc sweep finished"
    );
    // Best-effort run summary (§5.5): every mutating step above carried its
    // own fail-closed row — a lost summary loses metadata, never an unaudited
    // mutation.
    audit_best_effort(state, ctx, None, None, "gc.sweep", None, "ok").await;
    Ok(summary)
}

/// One candidate's purge outcome — the honest §5.5 labels (R6-A3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PurgeOutcome {
    /// Unlinked; carries the reclaimed byte size.
    Purged(u64),
    /// Gone before the purge could touch it (stat or unlink raced
    /// NotFound) — nothing to reclaim, bytes-absent is benign (§3.1).
    Missing,
    /// The mtime stability guard deferred it to a later run.
    Deferred,
    /// The unlink failed with a non-NotFound IO error; the bytes remain and
    /// a later run retries.
    Failed,
}

/// The `gc.object.purge` row shape (R6-A3): the attempted object's sha rides
/// in `detail` (migration 0004) so the audit trail identifies which bytes the
/// most destructive action in the system tried to destroy; `app_id` and
/// `subject_tag` stay `None` — an object purge is not a subject action (§5.5).
async fn audit_purge_row(
    state: &AppState,
    sha: &str,
    ip: Option<&str>,
    result: &str,
) -> Result<(), StoreError> {
    state
        .store
        .audit(AuditEntry {
            node: &state.config.node_id,
            app_id: None,
            subject_tag: None,
            action: "gc.object.purge",
            document_id: None,
            ip,
            request_id: None,
            result,
            detail: Some(sha),
        })
        .await
}

/// Best-effort outcome row for one purge attempt (R6-A3): the true result
/// after the fact — `ok` (unlinked), `not_found` (raced away), `deferred`
/// (stability guard), `error` (IO failure, bytes remain). Best-effort
/// because the mutation is already fixed when it runs; a lost row loses
/// metadata, never an unaudited mutation (§5.5).
async fn purge_outcome_row(state: &AppState, sha: &str, ip: Option<&str>, result: &str) {
    if let Err(e) = audit_purge_row(state, sha, ip, result).await {
        tracing::warn!(sha256 = %sha, result, error = %e, "gc purge outcome audit write failed");
    }
}

/// Attempts one candidate's purge with the R6-A2 ordering: the fail-closed
/// §5.5 gate row commits BEFORE the stat, so the awaited DB write never sits
/// between the stat and the unlink — the publish-race window (an upload
/// publishes bytes before refs: rename → record_upload, R6-A2) is exactly
/// stat → mtime-guard → unlink with no awaited op in it. The outcome row
/// (R6-A3) follows the unlink, best-effort; a crash between the two rows
/// leaves the attempted `purging` row — the documented contract.
async fn purge_candidate(
    state: &AppState,
    sha: &str,
    purge_cutoff_time: std::time::SystemTime,
    ip: Option<&str>,
) -> Result<PurgeOutcome, ApiError> {
    // The listing validated the digest when it reported the name; this
    // re-derivation cannot fail, and an ObjectError here is an internal
    // fault that must abort the sweep rather than skip a purge.
    let path = state.objects.object_path(sha)?;
    // §5.5 fail-closed gate: the purge never happens unaudited — a failed
    // audit write aborts the sweep BEFORE the stat/unlink is attempted.
    audit_purge_row(state, sha, ip, "purging")
        .await
        .map_err(|e| {
            tracing::warn!(sha256 = %sha, error = %e, "gc purge audit write failed; aborting purge (§5.5)");
            ApiError::Unavailable("service temporarily unavailable")
        })?;
    let meta = match tokio::fs::metadata(&path).await {
        Ok(meta) => meta,
        // Vanished since the listing — someone else collected it; a
        // content-addressed object has no other legitimate way to leave.
        Err(_) => {
            purge_outcome_row(state, sha, ip, "not_found").await;
            return Ok(PurgeOutcome::Missing);
        }
    };
    // Fresh-stat mtime stability guard (see module doc): skip objects
    // modified within the stability window, and undateable ones — the
    // conservative failure defers to a later run.
    let dateable = match meta.modified() {
        Ok(m) => m < purge_cutoff_time,
        Err(_) => false,
    };
    if !dateable {
        purge_outcome_row(state, sha, ip, "deferred").await;
        return Ok(PurgeOutcome::Deferred);
    }
    let outcome = match tokio::fs::remove_file(&path).await {
        Ok(()) => PurgeOutcome::Purged(meta.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Raced away between the stat and the unlink — nothing to
            // reclaim, nothing corrupted (bytes-absent is benign).
            PurgeOutcome::Missing
        }
        Err(e) => {
            tracing::warn!(sha256 = %sha, error = %e, "gc unlink failed; left for next run");
            PurgeOutcome::Failed
        }
    };
    purge_outcome_row(
        state,
        sha,
        ip,
        match outcome {
            PurgeOutcome::Purged(_) => "ok",
            PurgeOutcome::Missing => "not_found",
            PurgeOutcome::Deferred => "deferred",
            PurgeOutcome::Failed => "error",
        },
    )
    .await;
    Ok(outcome)
}

/// `POST /v1/internal/admin/gc` (§6 admin & ops, §5.8): the explicit sweep
/// trigger. Same gate shape as app registration: non-loopback peers get the
/// route-miss 404 (token never compared), then the admin bearer token.
/// Deliberately rate-limit-free: §5.7 enumerates the app-facing surfaces
/// (authorize, documents CRUD, byte endpoints); this is the internal surface
/// an operator calls.
pub(crate) async fn trigger_sweep(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !private_interface(&addr) {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    if !bearer(&headers).is_some_and(|t| state.admin_token.matches(&t)) {
        audit_best_effort(
            &state,
            &ctx.0,
            None,
            None,
            "admin.reject",
            None,
            "unauthorized",
        )
        .await;
        return Err(ApiError::Unauthorized("invalid admin token"));
    }
    // The sweep's own rows are background rows (request_id: None); the
    // trigger context rides on the sweep-summary row only.
    let sweep_ctx = RequestCtx {
        ip: ctx.0.ip.clone(),
        request_id: None,
    };
    let summary = run_sweep(&state, util::unix_now(), &sweep_ctx, GcBounds::default()).await?;
    Ok((StatusCode::OK, Json(summary)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AdminToken, Config, ENV_ADMIN_TOKEN_FILE, ENV_BASE_URL, ENV_DATA_ROOT, ENV_NODE_ID,
        ENV_SIGNING_SECRET_FILE,
    };
    use crate::documents::SubjectKind;
    use crate::manifest::{NewDocument, SoftDeleteOutcome, Store};
    use crate::rate_limit::RateLimiter;
    use crate::signing::{Signer, SigningKey, TTL_MAX_HARD_CAP_SECS};
    use axum::extract::State as ExtractState;
    use sqlx::Row;
    use std::collections::HashMap;
    use std::path::Path;

    /// Fixed synthetic clock for the grace-window tests (§5.9: synthetic
    /// fixtures only).
    const NOW: i64 = 1_700_000_000;
    const DAY: i64 = 86_400;

    async fn test_state(root: &Path) -> AppState {
        let vars: HashMap<&'static str, String> = HashMap::from([
            (ENV_NODE_ID, "n1".to_string()),
            (
                ENV_SIGNING_SECRET_FILE,
                "/srv/dokumenq/config/secrets/signing.key".to_string(),
            ),
            (
                ENV_ADMIN_TOKEN_FILE,
                "/srv/dokumenq/config/secrets/admin.token".to_string(),
            ),
            (ENV_BASE_URL, "https://dokumenq.ahaqqu.com".to_string()),
            (ENV_DATA_ROOT, root.display().to_string()),
        ]);
        let config = Config::load(|name| vars.get(name).cloned()).unwrap();
        std::fs::create_dir_all(config.manifest_db_path().parent().unwrap()).unwrap();
        let store = Store::open(&config.manifest_db_path(), 2).await.unwrap();
        let signer = Signer::new(
            SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            None,
            SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            config.node_id.clone(),
            config.base_url.clone(),
            TTL_MAX_HARD_CAP_SECS,
        );
        let limiter = Arc::new(RateLimiter::new(config.rate_limits));
        let objects = crate::storage::ObjectStore::new(&config.data_root);
        let disk =
            crate::metrics::DiskMonitor::new(config.data_root.clone(), config.disk_watermark_pct);
        AppState {
            config: Arc::new(config),
            store,
            signer,
            admin_token: AdminToken::synthetic("synthetic-fixture-token-0123456789"),
            objects,
            limiter,
            metrics: Arc::new(crate::metrics::Metrics::new()),
            disk,
        }
    }

    /// Publishes real bytes through the normal upload path and records the
    /// document (§3.2 documents + object_refs in one transaction). Returns
    /// (doc_id, sha256).
    async fn seed_document(
        state: &AppState,
        app: &str,
        subject: &str,
        kind: SubjectKind,
        content: &[u8],
        created_at: i64,
    ) -> (String, String) {
        let mut writer = state.objects.writer(content.len() as u64).await.unwrap();
        writer.write(content).await.unwrap();
        let stored = writer.finish().await.unwrap();
        let doc_id = ulid::Ulid::generate().to_string().to_lowercase();
        state
            .store
            .record_upload(
                NewDocument {
                    id: &doc_id,
                    app_id: app,
                    collection: None,
                    owner_subject: subject,
                    owner_subject_kind: kind,
                    filename: "f.bin",
                    mime: "application/octet-stream",
                    size: stored.size as i64,
                    sha256: &stored.sha256,
                    home_node: "n1",
                    created_at,
                },
                AuditEntry {
                    node: "n1",
                    app_id: Some(app),
                    subject_tag: None,
                    action: "document.upload",
                    document_id: Some(&doc_id),
                    ip: None,
                    request_id: None,
                    result: "ok",
                    detail: None,
                },
            )
            .await
            .unwrap();
        (doc_id, stored.sha256)
    }

    /// Publishes bytes WITHOUT a document — the orphan shape (a crash
    /// between rename and manifest commit, §3.1).
    async fn seed_orphan(state: &AppState, content: &[u8]) -> String {
        let mut writer = state.objects.writer(content.len() as u64).await.unwrap();
        writer.write(content).await.unwrap();
        writer.finish().await.unwrap().sha256
    }

    async fn soft_delete_at(state: &AppState, app: &str, doc_id: &str, deleted_at: i64) {
        let outcome = state
            .store
            .soft_delete_document(
                app,
                doc_id,
                deleted_at,
                AuditEntry {
                    node: "n1",
                    app_id: Some(app),
                    subject_tag: Some("tag"),
                    action: "document.delete",
                    document_id: Some(doc_id),
                    ip: None,
                    request_id: None,
                    result: "ok",
                    detail: None,
                },
            )
            .await
            .unwrap();
        assert!(matches!(outcome, SoftDeleteOutcome::Deleted { .. }));
    }

    /// Backdates an object's mtime before the purge stability window so it
    /// is purgeable in a sweep anchored at NOW.
    fn age_object(state: &AppState, sha: &str) {
        let path = state.objects.object_path(sha).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();
    }

    fn object_exists(state: &AppState, sha: &str) -> bool {
        state.objects.object_path(sha).unwrap().exists()
    }

    async fn doc_row_count(state: &AppState, doc_id: &str) -> i64 {
        sqlx::query("SELECT COUNT(*) AS n FROM documents WHERE id = ?1")
            .bind(doc_id)
            .fetch_one(state.store.pool())
            .await
            .unwrap()
            .get::<i64, _>("n")
    }

    async fn gc_action_count(state: &AppState, action: &str) -> i64 {
        sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?1")
            .bind(action)
            .fetch_one(state.store.pool())
            .await
            .unwrap()
            .get::<i64, _>("n")
    }

    async fn gc_action_result_count(state: &AppState, action: &str, result: &str) -> i64 {
        sqlx::query("SELECT COUNT(*) AS n FROM audit_log WHERE action = ?1 AND result = ?2")
            .bind(action)
            .bind(result)
            .fetch_one(state.store.pool())
            .await
            .unwrap()
            .get::<i64, _>("n")
    }

    #[test]
    fn grace_cutoff_anchors_on_deleted_at() {
        // §7.3/§9 Q6: 30 days confirmed; the anchor is the delete timestamp.
        // (A 0-day grace never reaches this function: Config::load rejects
        // it — see config::tests::rejects_a_zero_gc_grace_window.)
        assert_eq!(grace_cutoff(1_000_000, 30), 1_000_000 - 30 * DAY);
        assert_eq!(grace_cutoff(1_000_000, 1), 1_000_000 - DAY);
    }

    /// Grace-window boundary (§9 Q6): day 29 survives, day 30 (exactly the
    /// window) and day 31 are collected. Byte deletion follows the ref drop.
    #[tokio::test]
    async fn grace_window_boundary_29_30_31() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let mut shas = Vec::new();
        let mut ids = Vec::new();
        for (i, days) in [29i64, 30, 31].into_iter().enumerate() {
            let content = format!("doc-{i}").into_bytes();
            let (id, sha) = seed_document(
                &state,
                "app_a",
                "household:1",
                SubjectKind::Raw,
                &content,
                NOW - 40 * DAY,
            )
            .await;
            age_object(&state, &sha);
            soft_delete_at(&state, "app_a", &id, NOW - days * DAY).await;
            shas.push(sha);
            ids.push(id);
        }

        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 2, "day 30 and 31 collected");
        assert!(!summary.documents_remaining);

        // Day 29: fully intact — row, ref, bytes.
        assert_eq!(doc_row_count(&state, &ids[0]).await, 1);
        assert!(
            state.store.sha_is_referenced(&shas[0]).await.unwrap(),
            "day-29 ref intact"
        );
        assert!(object_exists(&state, &shas[0]));

        // Days 30/31: row gone, ref gone, bytes gone (last ref dropped →
        // purge, §3.2).
        for i in 1..3 {
            assert_eq!(doc_row_count(&state, &ids[i]).await, 0);
            assert!(!state.store.sha_is_referenced(&shas[i]).await.unwrap());
            assert!(!object_exists(&state, &shas[i]));
        }

        assert_eq!(gc_action_count(&state, "gc.document.collect").await, 2);
        // Each purge is a pair (R6-A3): the fail-closed `purging` gate row
        // plus the best-effort outcome row.
        assert_eq!(gc_action_count(&state, "gc.object.purge").await, 4);
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "purging").await,
            2
        );
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "ok").await,
            2
        );
        assert_eq!(gc_action_count(&state, "gc.sweep").await, 1);
    }

    /// Refcounted GC with dedupe siblings (§3.2): bytes stay while ANY
    /// sibling — live or soft-deleted, same app or cross-app — holds a ref,
    /// and are purged only when the LAST one is collected.
    #[tokio::test]
    async fn dedupe_siblings_survive_until_the_last_ref_drops() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let content = b"shared-payload".to_vec();

        // Three documents sharing one sha: app_a live, app_a expired,
        // app_b expired (cross-app dedupe — the sha refcount is global,
        // apps still never see each other's metadata, §2.3).
        let (doc_a, sha) = seed_document(
            &state,
            "app_a",
            "household:1",
            SubjectKind::Raw,
            &content,
            NOW - 40 * DAY,
        )
        .await;
        let (doc_b, _) = seed_document(
            &state,
            "app_a",
            "household:1",
            SubjectKind::Raw,
            &content,
            NOW - 40 * DAY,
        )
        .await;
        let (doc_c, _) = seed_document(
            &state,
            "app_b",
            "household:2",
            SubjectKind::Raw,
            &content,
            NOW - 40 * DAY,
        )
        .await;
        age_object(&state, &sha);
        soft_delete_at(&state, "app_a", &doc_b, NOW - 31 * DAY).await;
        soft_delete_at(&state, "app_b", &doc_c, NOW - 31 * DAY).await;

        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 2);
        assert_eq!(
            summary.objects_purged, 0,
            "app_a's live document holds the ref"
        );
        assert!(object_exists(&state, &sha));
        assert!(
            state.store.sha_is_referenced(&sha).await.unwrap(),
            "live sibling holds the ref"
        );
        assert_eq!(doc_row_count(&state, &doc_a).await, 1);
        assert_eq!(doc_row_count(&state, &doc_b).await, 0);
        assert_eq!(doc_row_count(&state, &doc_c).await, 0);

        // Last ref drops → bytes go.
        soft_delete_at(&state, "app_a", &doc_a, NOW - 31 * DAY).await;
        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 1);
        assert_eq!(summary.objects_purged, 1);
        assert!(!object_exists(&state, &sha));
        assert!(!state.store.sha_is_referenced(&sha).await.unwrap());
    }

    /// Live documents are never touched by the sweep — no deleted_at, no
    /// collection, no byte purge, whatever their age (§6: GC follows the
    /// soft delete, never creation).
    #[tokio::test]
    async fn live_documents_are_immune_even_when_ancient() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let (doc_id, sha) = seed_document(
            &state,
            "app_a",
            "household:1",
            SubjectKind::Raw,
            b"ancient-but-live",
            NOW - 400 * DAY,
        )
        .await;
        age_object(&state, &sha);

        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 0);
        assert_eq!(summary.objects_purged, 0);
        assert_eq!(doc_row_count(&state, &doc_id).await, 1);
        assert!(state.store.sha_is_referenced(&sha).await.unwrap());
        assert!(object_exists(&state, &sha));
    }

    /// Orphan pass (§3.1/§3.2): unreferenced bytes collect; fresh ones (the
    /// in-flight-publish guard) defer; foreign files and upload temp files
    /// are never in scope.
    #[tokio::test]
    async fn orphan_pass_collects_unreferenced_bytes_only() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let orphan = seed_orphan(&state, b"crashed-before-manifest").await;
        age_object(&state, &orphan);
        let fresh = seed_orphan(&state, b"published-moments-ago").await;
        // A foreign file in the fanout tree and an in-flight temp file must
        // never be reported — and therefore never purged.
        let foreign = dir.path().join("data").join("zz").join("not-a-digest");
        std::fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        std::fs::write(&foreign, b"foreign").unwrap();
        let tmp_part = dir.path().join("data").join("tmp").join("upload.part");
        std::fs::create_dir_all(tmp_part.parent().unwrap()).unwrap();
        std::fs::write(&tmp_part, b"partial").unwrap();

        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.objects_purged, 1, "only the aged orphan");
        assert_eq!(summary.skipped_fresh, 1, "fresh orphan deferred");
        assert_eq!(summary.bytes_freed, b"crashed-before-manifest".len() as u64);
        assert!(!object_exists(&state, &orphan));
        assert!(object_exists(&state, &fresh));
        assert!(foreign.exists());
        assert!(tmp_part.exists());
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "ok").await,
            1
        );

        // The deferred fresh orphan collects on a later run once stable.
        age_object(&state, &fresh);
        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.objects_purged, 1);
        assert!(!object_exists(&state, &fresh));
    }

    /// Crash-safety (task invariant): the sweep never creates
    /// refs-without-bytes — refs drop first (transaction), bytes only after
    /// a fresh re-read confirms zero refs; missing bytes are simply absent
    /// from the listing and never block collection.
    #[tokio::test]
    async fn collection_tolerates_bytes_already_missing() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let (doc_id, sha) = seed_document(
            &state,
            "app_a",
            "household:1",
            SubjectKind::Raw,
            b"lost-bytes",
            NOW - 40 * DAY,
        )
        .await;
        soft_delete_at(&state, "app_a", &doc_id, NOW - 31 * DAY).await;
        std::fs::remove_file(state.objects.object_path(&sha).unwrap()).unwrap();

        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 1);
        assert_eq!(summary.objects_purged, 0);
        assert_eq!(doc_row_count(&state, &doc_id).await, 0);
        assert!(!state.store.sha_is_referenced(&sha).await.unwrap());
    }

    /// Idempotence (task invariant): a second run is a no-op — nothing
    /// collected, nothing purged, nothing double-audited.
    #[tokio::test]
    async fn second_sweep_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let (doc_id, sha) = seed_document(
            &state,
            "app_a",
            "household:1",
            SubjectKind::Raw,
            b"collect-once",
            NOW - 40 * DAY,
        )
        .await;
        age_object(&state, &sha);
        soft_delete_at(&state, "app_a", &doc_id, NOW - 31 * DAY).await;

        let first = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(first.documents_collected, 1);
        assert_eq!(first.objects_purged, 1);

        let second = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(second.documents_collected, 0);
        assert_eq!(second.objects_purged, 0);
        assert_eq!(second.bytes_freed, 0);
        assert!(!second.documents_remaining);
        // No double rows: per-step actions unchanged, only the run summary
        // grew by one. The first run's purge left its pair (R6-A3); the
        // no-op re-run adds none.
        assert_eq!(gc_action_count(&state, "gc.document.collect").await, 1);
        assert_eq!(gc_action_count(&state, "gc.object.purge").await, 2);
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "ok").await,
            1
        );
        assert_eq!(gc_action_count(&state, "gc.sweep").await, 2);
    }

    /// Bounds (task invariant): a backlog unwinds across bounded runs
    /// instead of wedging the node; the summary reports the remainder.
    #[tokio::test]
    async fn document_bound_truncates_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let mut ids = Vec::new();
        for i in 0..4 {
            let (id, sha) = seed_document(
                &state,
                "app_a",
                "household:1",
                SubjectKind::Raw,
                format!("bounded-{i}").as_bytes(),
                NOW - 40 * DAY,
            )
            .await;
            age_object(&state, &sha);
            soft_delete_at(&state, "app_a", &id, NOW - (31 + i) * DAY).await;
            ids.push(id);
        }
        let bounds = GcBounds {
            max_documents: 2,
            ..Default::default()
        };
        let summary = run_sweep(&state, NOW, &RequestCtx::default(), bounds)
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 2);
        assert!(summary.documents_remaining, "operator must re-trigger");

        let summary = run_sweep(&state, NOW, &RequestCtx::default(), bounds)
            .await
            .unwrap();
        assert_eq!(summary.documents_collected, 2);
        assert!(!summary.documents_remaining);
        for id in &ids {
            assert_eq!(doc_row_count(&state, id).await, 0);
        }
    }

    /// Purge bounds: max objects and max bytes each stop the pass with the
    /// truncation flag while candidates remain; leftovers collect on the
    /// next run.
    #[tokio::test]
    async fn purge_bounds_stop_the_pass_and_report_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let mut shas = Vec::new();
        for i in 0..4 {
            let sha = seed_orphan(&state, format!("purge-bound-{i}").as_bytes()).await;
            age_object(&state, &sha);
            shas.push(sha);
        }

        let bounds = GcBounds {
            max_purge_objects: 2,
            ..Default::default()
        };
        let summary = run_sweep(&state, NOW, &RequestCtx::default(), bounds)
            .await
            .unwrap();
        assert_eq!(summary.objects_purged, 2);
        assert!(summary.objects_truncated, "candidates remained");
        let purged_so_far = shas.iter().filter(|s| !object_exists(&state, s)).count();
        assert_eq!(purged_so_far, 2);

        // Byte bound: each payload is 13 bytes; the first unlink frees 13 ≥
        // the bound, so the second candidate trips the check and the flag.
        let bounds = GcBounds {
            max_purge_bytes: 13,
            ..Default::default()
        };
        let summary = run_sweep(&state, NOW, &RequestCtx::default(), bounds)
            .await
            .unwrap();
        assert_eq!(summary.objects_purged, 1);
        assert!(summary.objects_truncated, "two candidates remained");
        assert_eq!(shas.iter().filter(|s| !object_exists(&state, s)).count(), 3);

        // Unbounded run collects the remainder.
        let summary = run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();
        assert_eq!(summary.objects_purged, 1);
        assert!(!summary.objects_truncated);
        assert!(shas.iter().all(|s| !object_exists(&state, s)));
    }

    /// §5.5 rows: per-document collections carry the app, the document id,
    /// and the KIND-EXACT derived tag (never the raw subject); purges and
    /// the run summary are rows too.
    #[tokio::test]
    async fn audit_rows_carry_tag_not_raw_subject() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let (doc_id, sha) = seed_document(
            &state,
            "app_a",
            "household:7",
            SubjectKind::Raw,
            b"audited",
            NOW - 40 * DAY,
        )
        .await;
        age_object(&state, &sha);
        soft_delete_at(&state, "app_a", &doc_id, NOW - 31 * DAY).await;

        run_sweep(&state, NOW, &RequestCtx::default(), GcBounds::default())
            .await
            .unwrap();

        let row = sqlx::query(
            "SELECT app_id, subject_tag, document_id, result FROM audit_log
             WHERE action = 'gc.document.collect'",
        )
        .fetch_one(state.store.pool())
        .await
        .unwrap();
        let tag = state.signer.subject_tag("household:7");
        assert_eq!(row.get::<String, _>("app_id"), "app_a");
        assert_eq!(row.get::<String, _>("document_id"), doc_id);
        assert_eq!(row.get::<String, _>("subject_tag"), tag);
        assert_ne!(row.get::<String, _>("subject_tag"), "household:7");
        assert_eq!(row.get::<String, _>("result"), "ok");

        // The purge pair (R6-A3): the fail-closed gate row carries the sha
        // in `detail` with result `purging`, the outcome row records the
        // true unlink result — both identify the object.
        let gate = sqlx::query(
            "SELECT app_id, subject_tag, document_id, result, detail FROM audit_log
             WHERE action = 'gc.object.purge' AND result = 'purging'",
        )
        .fetch_one(state.store.pool())
        .await
        .unwrap();
        assert!(gate.get::<Option<String>, _>("app_id").is_none());
        assert!(gate.get::<Option<String>, _>("subject_tag").is_none());
        assert_eq!(
            gate.get::<Option<String>, _>("detail").as_deref(),
            Some(sha.as_str())
        );

        let outcome = sqlx::query(
            "SELECT result, detail FROM audit_log
             WHERE action = 'gc.object.purge' AND result = 'ok'",
        )
        .fetch_one(state.store.pool())
        .await
        .unwrap();
        assert_eq!(
            outcome.get::<Option<String>, _>("detail").as_deref(),
            Some(sha.as_str())
        );
        assert_eq!(gc_action_count(&state, "gc.object.purge").await, 2);
    }

    /// R6-A2 ordering proof + R6-A3 NotFound outcome: the `purging` gate row
    /// commits BEFORE the stat, so a candidate whose bytes vanished before
    /// the stat is still audited (the old stat-first order wrote no row for
    /// it) and the outcome row records the raced `not_found` honestly.
    #[tokio::test]
    async fn purge_gate_row_precedes_the_stat_and_races_record_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        // A digest that was listed but whose bytes are absent at stat time —
        // the "raced away since the listing" shape.
        let sha = "a".repeat(64);
        let purge_cutoff_time = UNIX_EPOCH + Duration::from_secs((NOW - 3_600) as u64);

        let outcome = purge_candidate(&state, &sha, purge_cutoff_time, None)
            .await
            .unwrap();
        assert_eq!(outcome, PurgeOutcome::Missing);
        assert!(!object_exists(&state, &sha));

        // The gate row exists (audit precedes the stat) and names the sha;
        // the outcome row records the raced NotFound.
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "purging").await,
            1
        );
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "not_found").await,
            1
        );
        let gate: Option<String> = sqlx::query(
            "SELECT detail FROM audit_log
             WHERE action = 'gc.object.purge' AND result = 'purging'",
        )
        .fetch_one(state.store.pool())
        .await
        .unwrap()
        .get("detail");
        assert_eq!(gate.as_deref(), Some(sha.as_str()));
    }

    /// R6-A3 success path: a real purge commits the pair — the fail-closed
    /// `purging` gate row, then the true `ok` outcome — both carrying the
    /// sha in `detail` (migration 0004).
    #[tokio::test]
    async fn purge_success_writes_gate_and_outcome_rows_with_the_sha() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path()).await;
        let sha = seed_orphan(&state, b"purged-pair").await;
        age_object(&state, &sha);
        let purge_cutoff_time = UNIX_EPOCH + Duration::from_secs((NOW - 3_600) as u64);

        let outcome = purge_candidate(&state, &sha, purge_cutoff_time, None)
            .await
            .unwrap();
        assert_eq!(outcome, PurgeOutcome::Purged(b"purged-pair".len() as u64));
        assert!(!object_exists(&state, &sha));
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "purging").await,
            1
        );
        assert_eq!(
            gc_action_result_count(&state, "gc.object.purge", "ok").await,
            1
        );
        let details: Vec<String> = sqlx::query(
            "SELECT detail FROM audit_log WHERE action = 'gc.object.purge' ORDER BY id",
        )
        .fetch_all(state.store.pool())
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.get("detail"))
        .collect();
        assert_eq!(details, [sha.clone(), sha]);
    }

    /// The §6 admin trigger's gates: non-loopback → route-miss 404 (no rows,
    /// token never compared); loopback with a wrong token → 401 + audited
    /// reject; loopback with the admin token → 200 + summary.
    #[tokio::test]
    async fn trigger_endpoint_is_gated_and_returns_the_summary() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(test_state(dir.path()).await);

        let non_loopback: SocketAddr = "192.168.1.9:51000".parse().unwrap();
        let response = trigger_sweep(
            ExtractState(state.clone()),
            ConnectInfo(non_loopback),
            crate::audit::AuditCtx(crate::audit::RequestCtx::default()),
            HeaderMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(gc_action_count(&state, "admin.reject").await, 0);

        let loopback: SocketAddr = "127.0.0.1:51000".parse().unwrap();
        let mut bad = HeaderMap::new();
        bad.insert("authorization", "Bearer wrong-token".parse().unwrap());
        let response = trigger_sweep(
            ExtractState(state.clone()),
            ConnectInfo(loopback),
            crate::audit::AuditCtx(crate::audit::RequestCtx::default()),
            bad,
        )
        .await
        .unwrap_err();
        assert!(matches!(response, ApiError::Unauthorized(_)));
        assert_eq!(gc_action_count(&state, "admin.reject").await, 1);

        let mut good = HeaderMap::new();
        good.insert(
            "authorization",
            "Bearer synthetic-fixture-token-0123456789".parse().unwrap(),
        );
        let response = trigger_sweep(
            ExtractState(state.clone()),
            ConnectInfo(loopback),
            crate::audit::AuditCtx(crate::audit::RequestCtx::default()),
            good,
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let summary: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(summary["documents_collected"], 0);
        assert_eq!(summary["objects_purged"], 0);
        assert_eq!(gc_action_count(&state, "gc.sweep").await, 1);
    }
}
