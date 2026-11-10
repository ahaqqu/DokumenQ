//! The §6 admin & ops handlers (DESIGN.md §2.5.2, §2.3, §5.4, §6, §7.5):
//! app registration (issues `app_id` + secret ONCE), the app list, the
//! policy PATCH (§6 — the same validators as registration, one copy),
//! secret rotation (§6 — new secret shown once, old hash replaced
//! immediately), revoke, and the `/metrics` scrape. Extracted from `http.rs`
//! (the B1 split — the
//! router/serve plumbing stays there; these handlers own the admin-token +
//! private-interface gate family). The gate discipline: a non-loopback peer
//! answers the same empty route-miss 404 a missing route would (the token
//! is never compared, no rows written); a loopback peer without the token
//! answers the typed 401 + `admin.reject` audit row (§5.5, §5.8).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;

use crate::app_auth::bearer;
use crate::audit::audit_best_effort;
use crate::cors;
use crate::error::ApiError;
use crate::http::{AppState, private_interface};
use crate::manifest::{DataClass, NewAppCredential};
use crate::util;

/// The §6 registration request body (§2.3, §2.6, §5.4): every field is
/// optional with a safe default — no origins (server-side app), `general`
/// data class, no aggregate quotas, the config-default upload cap.
#[derive(Debug, Default, Deserialize)]
pub struct RegisterAppRequest {
    /// §2.6 CORS allowlist for browser transfers (Mode B). Empty = the app
    /// is server-side only (Mode A) and byte endpoints answer no CORS
    /// headers for it.
    pub allowed_origins: Option<Vec<String>>,
    /// §5.4 data class: `general` (default) or `identity` (requires the
    /// vps-written LUKS attestation, §5.4 amendment 1 #4).
    pub data_class: Option<String>,
    /// Aggregate live-bytes quota in bytes (§2.3: logical bytes, not deduped
    /// disk). `None`/`null` = unlimited.
    pub quota_bytes: Option<i64>,
    /// Aggregate live-object-count quota. `None`/`null` = unlimited.
    pub quota_objects: Option<i64>,
    /// Per-object upload cap override (§2.3: the override wins over the
    /// config default, clamped to the config ceiling).
    pub max_upload_bytes: Option<i64>,
    /// §3.2/§9.1.9 per-app soft-delete → hard-delete window override in
    /// days. `None`/`null` = the global `DOKUMENQ_GC_GRACE_DAYS`; `0` is
    /// allowed PER APP (the vault's hard-delete contract) — only the global
    /// knob forbids it.
    pub gc_grace_days: Option<i64>,
}

/// The admin-token gate shared by the §6 internal/admin handlers (§5.8):
/// the private-interface check runs FIRST (empty route-miss 404
/// off-loopback, token never compared, no rows), then the constant-time
/// token check (a failure writes the audited reject row and answers the
/// typed 401). The `Err` side IS the response to return.
async fn admin_gate(
    state: &AppState,
    addr: &SocketAddr,
    ctx: &crate::audit::RequestCtx,
    headers: &HeaderMap,
) -> Result<(), Box<Response>> {
    if !private_interface(addr) {
        return Err(Box::new(StatusCode::NOT_FOUND.into_response()));
    }
    if !bearer(headers).is_some_and(|t| state.admin_token.matches(&t)) {
        audit_best_effort(state, ctx, None, None, "admin.reject", None, "unauthorized").await;
        return Err(Box::new(
            ApiError::Unauthorized("invalid admin token").into_response(),
        ));
    }
    Ok(())
}

/// §2.6 origin-list validation, shared by registration and PATCH (§6: the
/// PATCH validator MUST NOT drift from registration's — one copy). Empty/
/// omitted = server-side only; entries are normalized and deduped.
fn validate_origin_list(origins: &Option<Vec<String>>) -> Result<Vec<String>, ApiError> {
    let Some(list) = origins else {
        return Ok(Vec::new());
    };
    let mut seen: Vec<String> = Vec::with_capacity(list.len());
    for origin in list {
        let normalized = cors::validate_origin(origin)
            .map_err(|e| ApiError::BadRequest(format!("allowed_origins: {e}")))?;
        let normalized = normalized.as_str().to_string();
        if !seen.contains(&normalized) {
            seen.push(normalized);
        }
    }
    Ok(seen)
}

/// §5.4 data-class resolution with the at-rest attestation gate (amendment 1
/// #4), shared by registration and PATCH: `identity` without the
/// vps-written LUKS attestation is a fail-closed 503 BEFORE any row changes,
/// with its audited reject row.
async fn resolve_data_class(
    state: &AppState,
    ctx: &crate::audit::RequestCtx,
    raw: Option<&str>,
) -> Result<DataClass, ApiError> {
    match raw {
        None | Some("general") => Ok(DataClass::General),
        Some("identity") => {
            if !state.config.at_rest_attested() {
                audit_best_effort(
                    state,
                    ctx,
                    None,
                    None,
                    "admin.app.reject",
                    None,
                    "at_rest_unattested",
                )
                .await;
                return Err(ApiError::Unavailable(
                    "data_class=identity requires the §5.4 at-rest attestation on this host",
                ));
            }
            Ok(DataClass::Identity)
        }
        Some(other) => Err(ApiError::BadRequest(format!(
            "data_class must be general or identity, got {other:?}"
        ))),
    }
}

/// §2.3/§3.2 policy-number validation, shared by registration and PATCH
/// (§6): quotas and the per-object override are positive (zero would
/// silently mean "unlimited" under an `IS NOT NULL` read — rejected
/// instead), the override is clamped to the §7.3 ceiling, and the per-app
/// grace override may be 0 (the vault's hard-delete contract) but never
/// negative.
fn validate_policy_values(
    quota_bytes: Option<i64>,
    quota_objects: Option<i64>,
    max_upload_bytes: Option<i64>,
    gc_grace_days: Option<i64>,
    state: &AppState,
) -> Result<(), ApiError> {
    for (name, value) in [
        ("quota_bytes", quota_bytes),
        ("quota_objects", quota_objects),
        ("max_upload_bytes", max_upload_bytes),
    ] {
        if value.is_some_and(|v| v <= 0) {
            return Err(ApiError::BadRequest(format!("{name} must be > 0")));
        }
    }
    // §3.2/§9.1.9: the per-app grace override may be 0 (the vault's
    // hard-delete contract) — only negative days are a misconfiguration.
    if gc_grace_days.is_some_and(|v| v < 0) {
        return Err(ApiError::BadRequest(
            "gc_grace_days must be >= 0 (0 = hard delete; omitted = global default)".into(),
        ));
    }
    if let Some(max) = max_upload_bytes
        && max > i64::try_from(state.config.max_upload_bytes_ceiling).unwrap_or(i64::MAX)
    {
        return Err(ApiError::BadRequest(
            "max_upload_bytes exceeds the configured ceiling".into(),
        ));
    }
    Ok(())
}

/// The §6 policy view of one app — the list row shape, never secret
/// material (§5.4). Shared by the list, PATCH, and rotate responses so the
/// three cannot drift.
fn app_policy_json(app: &crate::manifest::AppAdminView) -> serde_json::Value {
    let origins: Vec<String> = serde_json::from_str(&app.allowed_origins).unwrap_or_default();
    json!({
        "app_id": app.app_id,
        "allowed_origins": origins,
        "data_class": app.data_class,
        "quota_bytes": app.quota_bytes,
        "quota_objects": app.quota_objects,
        "max_upload_bytes": app.max_upload_bytes,
        "gc_grace_days": app.gc_grace_days,
        "created_at": app.created_at,
        "revoked_at": app.revoked_at,
    })
}

/// `GET /metrics` (§6, §7.5): the Prometheus text exposition — counters from
/// [`crate::metrics::Metrics`], gauges computed at scrape time (disk via the
/// §7.3 monitor, manifest/audit sizes, snapshot age). Admin listener only,
/// admin token required (§2.5.2); scraped over SSH/tailnet or a loopback-only
/// scrape — never through the public vhost (§7.5).
pub(crate) async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
) -> Response {
    if !private_interface(&addr) {
        return StatusCode::NOT_FOUND.into_response();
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
        return ApiError::Unauthorized("invalid admin token").into_response();
    }

    let mut body = state.metrics.render_counters();

    // Disk gauges (§7.5): used/headroom bytes + the used-% the §7.3
    // watermark judges. An unobservable disk renders nothing — the absent
    // series is the alert's blind spot, a wrong 0 would not be.
    if let Some(usage) = state.disk.usage() {
        let watermark = state.disk.watermark_pct;
        body.push_str("# HELP dokumenq_disk_bytes Data-root filesystem capacity.\n");
        body.push_str("# TYPE dokumenq_disk_bytes gauge\n");
        body.push_str(&format!(
            "dokumenq_disk_bytes{{kind=\"total\"}} {}\n",
            usage.total_bytes
        ));
        body.push_str(&format!(
            "dokumenq_disk_bytes{{kind=\"free\"}} {}\n",
            usage.free_bytes
        ));
        body.push_str(
            "# HELP dokumenq_disk_used_percent Data-root used percentage (§7.3 watermark input).\n",
        );
        body.push_str("# TYPE dokumenq_disk_used_percent gauge\n");
        body.push_str(&format!(
            "dokumenq_disk_used_percent{{watermark=\"{watermark}\"}} {}\n",
            usage.used_pct,
        ));
    }

    // Manifest + audit sizes (§7.5 "manifest and audit DB sizes"). The WAL
    // sidecar is counted with the db: it is state a restore needs.
    let mut manifest_bytes = file_size(&state.config.manifest_db_path());
    manifest_bytes += file_size(&state.config.manifest_db_path().with_extension("db-wal"));
    body.push_str("# HELP dokumenq_manifest_bytes Manifest database size (db + WAL).\n");
    body.push_str("# TYPE dokumenq_manifest_bytes gauge\n");
    body.push_str(&format!("dokumenq_manifest_bytes {manifest_bytes}\n"));

    // Audit rows: append-only (§5.5) and AUTOINCREMENT, so MAX(id) IS the
    // row count — a full scan on every scrape would not be.
    let audit_rows = sqlx::query("SELECT COALESCE(MAX(id), 0) AS n FROM audit_log")
        .fetch_one(state.store.pool())
        .await
        .ok()
        .and_then(|row| row.try_get::<i64, _>("n").ok())
        .unwrap_or(0);
    body.push_str(
        "# HELP dokumenq_audit_rows Append-only audit rows (§5.5; never purged in v1).\n",
    );
    body.push_str("# TYPE dokumenq_audit_rows gauge\n");
    body.push_str(&format!("dokumenq_audit_rows {audit_rows}\n"));

    // Quota leases in flight (§2.3 A7) — an operator sanity signal for the
    // reserve/settle machinery.
    let reservations = sqlx::query("SELECT COUNT(*) AS n FROM quota_reservations")
        .fetch_one(state.store.pool())
        .await
        .ok()
        .and_then(|row| row.try_get::<i64, _>("n").ok())
        .unwrap_or(0);
    body.push_str("# HELP dokumenq_quota_reservations In-flight quota reservations (§2.3).\n");
    body.push_str("# TYPE dokumenq_quota_reservations gauge\n");
    body.push_str(&format!("dokumenq_quota_reservations {reservations}\n"));

    // Backup age (§7.5): the newest local manifest snapshot's age in
    // seconds; absent series = no snapshot yet (the §7.5 alert on age > 26 h
    // must not fire on an empty directory).
    if let Some(age) =
        crate::backup::snapshot_age_secs(&state.config.snapshots_dir(), util::unix_now())
    {
        body.push_str(
            "# HELP dokumenq_snapshot_age_seconds Age of the newest local manifest snapshot (§5.6).\n",
        );
        body.push_str("# TYPE dokumenq_snapshot_age_seconds gauge\n");
        body.push_str(&format!("dokumenq_snapshot_age_seconds {age}\n"));
    }

    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// Best-effort file size (gauge input; a missing file is 0).
fn file_size(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// `POST /v1/internal/admin/apps` (§6): issues `app_id` + 256-bit secret
/// once, together with the §2.3/§2.6/§5.4 policy (`allowed_origins`,
/// `data_class`, quotas). The response body is the only plaintext secret
/// that ever exists (§2.3); the manifest keeps the SHA-256 hash. An empty
/// body means "all defaults" — the credential-plus-policy shape a
/// server-side app needs is one POST away.
pub(crate) async fn register_app(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    // Non-loopback peers get the same empty 404 a missing route would —
    // indistinguishable, per the §2.3 no-existence-leak style — and the
    // token is never even compared (before any audit work, too: a route
    // miss leaves no rows).
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let req: RegisterAppRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        RegisterAppRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid request body: {e}")))?
    };

    // §2.6: origin strings are validated here so the byte path can echo a
    // matched origin verbatim without re-parsing attacker input.
    let origins = validate_origin_list(&req.allowed_origins)?;
    let allowed_origins_json =
        serde_json::to_string(&origins).expect("a JSON array of strings serializes");

    // §5.4 (amendment 1 #4): identity-class data is a provisioning gate —
    // no LUKS attestation on this host, no identity registration. Fail
    // closed BEFORE the credential row exists: an identity app must never
    // come to life unattested.
    let data_class = resolve_data_class(&state, &ctx, req.data_class.as_deref()).await?;

    // §2.3 quotas: positive, and the per-object override clamped to the
    // §7.3 ceiling — the SAME validator PATCH runs (no drift, §6).
    validate_policy_values(
        req.quota_bytes,
        req.quota_objects,
        req.max_upload_bytes,
        req.gc_grace_days,
        &state,
    )?;

    let app_id = format!("app_{}", util::new_ulid());
    let secret = random_secret();
    let secret_hash = util::sha256_hex(secret.as_bytes());
    state
        .store
        .insert_app_credential(NewAppCredential {
            app_id: &app_id,
            secret_hash: &secret_hash,
            allowed_origins_json: &allowed_origins_json,
            data_class,
            quota_bytes: req.quota_bytes,
            quota_objects: req.quota_objects,
            max_upload_bytes: req.max_upload_bytes,
            gc_grace_days: req.gc_grace_days,
            created_at: util::unix_now(),
        })
        .await?;
    audit_best_effort(
        &state,
        &ctx,
        Some(&app_id),
        None,
        "admin.app.registered",
        None,
        "ok",
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "app_id": app_id,
            "secret": secret,
            "allowed_origins": origins,
            "data_class": data_class.as_str(),
            "quota_bytes": req.quota_bytes,
            "quota_objects": req.quota_objects,
            "max_upload_bytes": req.max_upload_bytes,
            "gc_grace_days": req.gc_grace_days,
        })),
    )
        .into_response())
}

/// `GET /v1/internal/admin/apps` (§6): the §2.3/§2.6/§5.4 policy and state
/// of every registered app — never secret material (hashes stay in the
/// manifest module).
pub(crate) async fn list_apps(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let apps: Vec<serde_json::Value> = state
        .store
        .list_apps()
        .await?
        .iter()
        .map(app_policy_json)
        .collect();
    Ok((StatusCode::OK, Json(json!({ "apps": apps }))).into_response())
}

/// `POST /v1/internal/admin/apps/{id}/revoke` (§6): sets `revoked_at` —
/// the app token stops authenticating immediately, outstanding signed URLs
/// die within one TTL (§2.3). Audited; an unknown app is a typed 404.
pub(crate) async fn revoke_app(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
    Path(app_id): Path<String>,
) -> Result<Response, ApiError> {
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let revoked = state.store.revoke_app(&app_id, util::unix_now()).await?;
    if !revoked {
        audit_best_effort(
            &state,
            &ctx,
            Some(&app_id),
            None,
            "admin.app.reject",
            None,
            "not_found",
        )
        .await;
        return Err(ApiError::NotFound("app not found"));
    }
    audit_best_effort(
        &state,
        &ctx,
        Some(&app_id),
        None,
        "admin.app.revoked",
        None,
        "ok",
    )
    .await;
    Ok((
        StatusCode::OK,
        Json(json!({ "app_id": app_id, "revoked_at": util::unix_now() })),
    )
        .into_response())
}

fn random_secret() -> String {
    use base64::Engine as _;
    // rand 0.10 renamed the OS source: OsRng -> SysRng, TryRngCore -> TryRng.
    // Deliberately the OS entropy source, not a PRNG: this is a 256-bit app
    // secret shown once (§6), so it must come from the kernel CSPRNG.
    use rand::TryRng;
    let mut buf = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut buf)
        .expect("OS entropy source failed");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

/// Tri-state PATCH deserialization (§6 PATCH): serde's plain
/// `Option<Option<T>>` collapses a JSON `null` and a MISSING field into the
/// same `None`, so the clear-vs-untouched distinction needs this wrapper —
/// missing → `None` (leave the stored policy untouched), `null` →
/// `Some(None)` (clear to unlimited / global default / empty allowlist),
/// a value → `Some(Some(v))` (validate and set).
fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(de).map(Some)
}

/// The §6 PATCH request body: the same fields as registration, but each is
/// tri-state — omitted = leave the stored policy untouched, `null` = clear
/// (unlimited quotas / the global grace window / an empty allowlist /
/// `general`), a value = validate and set. [`double_option`] makes the three
/// shapes distinguishable.
#[derive(Debug, Default, Deserialize)]
pub struct UpdateAppPolicyRequest {
    #[serde(default, deserialize_with = "double_option")]
    pub allowed_origins: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "double_option")]
    pub data_class: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub quota_bytes: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub quota_objects: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub max_upload_bytes: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub gc_grace_days: Option<Option<i64>>,
}

/// `PATCH /v1/internal/admin/apps/{app_id}` (§6 PATCH, §2.3): updates a
/// registered app's policy — quotas, per-object cap override, grace window,
/// §2.6 CORS allowlist, and the §5.4 data class (the design's §6 "Quotas /
/// origins / data class"; the §6 sketch's CIDR allowlist has no schema
/// column to land on and stays unshipped, API.md §9). Validation runs the
/// SAME helpers registration runs (no drift), and the response is the
/// §6 policy view — the list row shape, never secret material.
pub(crate) async fn patch_app(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
    Path(app_id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    // An empty body is a legal no-op PATCH (read-back of the policy); a
    // malformed one is the typed 400.
    let req: UpdateAppPolicyRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        UpdateAppPolicyRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid request body: {e}")))?
    };

    // Validate every SET value against the registration rules BEFORE
    // touching the row — a PATCH that fails validation changes nothing.
    let origins_json = match &req.allowed_origins {
        None => None,
        Some(list) => {
            let origins = validate_origin_list(list)?;
            Some(serde_json::to_string(&origins).expect("a JSON array of strings serializes"))
        }
    };
    let data_class = match &req.data_class {
        None => None,
        Some(None) => Some(DataClass::General),
        Some(Some(raw)) => Some(resolve_data_class(&state, &ctx, Some(raw)).await?),
    };
    // Tri-state numbers: validate only the SET arms (the clear arm is
    // always legal — unlimited is registration's default posture).
    validate_policy_values(
        req.quota_bytes.flatten(),
        req.quota_objects.flatten(),
        req.max_upload_bytes.flatten(),
        req.gc_grace_days.flatten(),
        &state,
    )?;

    let update = crate::manifest::AppPolicyUpdate {
        allowed_origins_json: origins_json,
        data_class,
        quota_bytes: req.quota_bytes,
        quota_objects: req.quota_objects,
        max_upload_bytes: req.max_upload_bytes,
        gc_grace_days: req.gc_grace_days,
    };
    let Some(app) = state.store.update_app_policy(&app_id, update).await? else {
        // The admin surface's uniform unknown-app answer (the revoke
        // precedent): typed 404 + audited reject row.
        audit_best_effort(
            &state,
            &ctx,
            Some(&app_id),
            None,
            "admin.app.reject",
            None,
            "not_found",
        )
        .await;
        return Err(ApiError::NotFound("app not found"));
    };
    audit_best_effort(
        &state,
        &ctx,
        Some(&app_id),
        None,
        "admin.app.updated",
        None,
        "ok",
    )
    .await;

    Ok((StatusCode::OK, Json(app_policy_json(&app))).into_response())
}

/// `POST /v1/internal/admin/apps/{app_id}/rotate` (§6 rotate, §2.3
/// "rotation = issue new credential, revoke old"): mints a fresh 256-bit
/// secret, replaces the stored hash — the old secret stops authenticating
/// IMMEDIATELY (no `secret_prev_hash` overlap window in the shipped schema;
/// the deviation from the DESIGN.md §5.12/§6 sketch is disclosed in API.md
/// §9) — and returns the new plaintext exactly once (registration
/// semantics, §2.3). Audited; an unknown app is the admin surface's typed
/// 404.
pub(crate) async fn rotate_app_secret(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ctx: crate::audit::AuditCtx,
    headers: HeaderMap,
    Path(app_id): Path<String>,
) -> Result<Response, ApiError> {
    let ctx = ctx.0;
    if let Err(response) = admin_gate(&state, &addr, &ctx, &headers).await {
        return Ok(*response);
    }

    let secret = random_secret();
    let secret_hash = util::sha256_hex(secret.as_bytes());
    let Some(app) = state.store.rotate_app_secret(&app_id, &secret_hash).await? else {
        audit_best_effort(
            &state,
            &ctx,
            Some(&app_id),
            None,
            "admin.app.reject",
            None,
            "not_found",
        )
        .await;
        return Err(ApiError::NotFound("app not found"));
    };
    // The §5.12 rotation audit name for the app-credential half.
    audit_best_effort(
        &state,
        &ctx,
        Some(&app_id),
        None,
        "admin.app.rotated",
        None,
        "ok",
    )
    .await;

    let mut body = app_policy_json(&app);
    body["secret"] = json!(secret);
    body["rotated_at"] = json!(util::unix_now());
    Ok((StatusCode::OK, Json(body)).into_response())
}
