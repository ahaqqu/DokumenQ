//! App-token documents surface (DESIGN.md §2.3, §3.2, §5.5, §6): the CRUD
//! endpoints (list, get metadata, soft-delete, restore) and the server-side
//! upload (`PUT /v1/documents`, the adapter path). Its own HTTP subdomain (the
//! [`crate::byte_endpoints`] precedent): it shares
//! [`crate::http::AppState`], the shared audit helpers, the uniform
//! no-existence-leak 404, and — for the upload — the exact byte-path
//! hardening plumbing via [`crate::upload`] (§5.3 cap/sniff/allowlist rules
//! have ONE copy; the byte path consumes the same helpers), so `http.rs`
//! stays thin and the two upload surfaces cannot drift.
//!
//! Visibility model (§2.3, §6): requests authenticate with the app bearer
//! secret through the [`crate::app_auth`] identity extractors, which also
//! run the §5.7 pre-auth per-IP gate and write the auth-failure reject rows
//! (R3-B4); every query is scoped by
//! the authenticated `app_id`, so a foreign app's document is
//! indistinguishable from a missing one — unknown, foreign, and
//! soft-deleted documents all answer [`crate::error::uniform_not_found`]
//! (§6: soft delete makes every later GET/list treat the document as
//! nonexistent; never a distinct "was deleted" body). The typed 401 for a
//! missing bearer happens before any lookup and leaks nothing.
//!
//! Upload (§6 `PUT /v1/documents`, deferred by the CRUD slice): the app
//! backend transfers bytes server-side as `multipart/form-data` — metadata
//! fields (`subject` required, `collection`/`sha256` optional) precede the
//! `file` part — with the SAME hardening as the signed-PUT path (§6: "Same
//! hardening as the signed-PUT path"): per-object cap at completion
//! (§2.3), Content-Length pre-check + per-chunk streaming cap (§5.3),
//! magic-byte sniff vs declared mime — reject (415), never override —
//! sanitized filenames, and the §5.7 per-subject upload bucket keyed on
//! the derived subject_tag (both upload paths draw one per-subject budget).
//! The subject is stored RAW (§3.2) with `subject_kind = 'raw'` — the
//! write-time raw-vs-tag disambiguation (R3-A1 adjudication, migration
//! 0002) — and never enters URLs or audit rows: success rows carry the
//! HMAC-derived subject_tag (A1 pattern).
//!
//! Soft delete (§6, §9 Q6): DELETE sets `deleted_at` and writes its audit
//! row in the same transaction (§6: "audit row written in the same
//! transaction"); the doc_id stays taken (a replayed signed-PUT URL is
//! still a typed 409, R2-A1) and `object_refs` rows survive — refcounted
//! GC (§3.2) drops refs only at hard-delete time, after the grace window.
//!
//! Restore (§6 restore): the undo half of that window — POST restore clears
//! `deleted_at` on the app's own tombstoned row (same-transaction audit,
//! fail-closed), re-arming a fresh window on any re-delete. Unknown,
//! foreign, live, and GC-collected rows all answer the uniform 404 (§2.3 —
//! a live row must not be distinguishable from a missing one through the
//! restore surface either).
//!
//! Audit (§5.5): the upload's success row commits in the SAME transaction
//! as the documents + object_refs rows (record_upload — the byte path's
//! fail-closed rule, not weakened); get and delete are fail-closed on
//! their audit rows (the disclosure/removal must not happen unaudited —
//! the mint/byte-GET rule); the list row is best-effort (§6 marks only
//! DELETE same-transaction; a lost enumeration row must not 503 the
//! endpoint). Rows carry the subject_tag, never a raw subject: the kind
//! column (`subject_kind`) says which shape `owner_subject` is, so the tag
//! is taken verbatim only for byte-path rows and derived for raw rows —
//! exact, never a shape guess.

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app_auth::{AppAction, AppIdentity, DocIdentity};
use crate::audit::{RequestCtx, audit, audit_best_effort};
use crate::canonical::{normalize_subject_field, valid_canonical_field};
use crate::error::{ApiError, uniform_not_found};
use crate::http::AppState;
use crate::manifest::{DocumentRecord, ListFilter, RestoreOutcome, SoftDeleteOutcome, SubjectKind};
use crate::rate_limit::Surface;
use crate::signing::Signer;
use crate::util;

mod upload;

/// The GC subdomain (§3.2 refcounted GC, §9 Q6 grace window): the sweep
/// engine and its §6 internal/admin trigger endpoint. A sibling of
/// [`upload`] for the same reason the byte path got its own subdomain —
/// the sweep has its own gate (admin token, §5.8) and its own crash-safety
/// ordering rules; keeping them beside the document semantics they operate
/// on keeps `http.rs` thin.
pub(crate) mod gc;

/// R3-B4 markers: each CRUD endpoint declares its reject-row action (§5.5)
/// and its §5.7 per-IP surface for the [`crate::app_auth`] identity
/// extractors. The extractors then perform the pre-auth per-IP gate and the
/// authentication (writing exactly the reject rows these handlers used to
/// write by hand).
pub(crate) struct DocumentGetAction;

impl AppAction for DocumentGetAction {
    const REJECT_ACTION: &'static str = "document.get.reject";
    const SURFACE: Surface = Surface::Documents;
}

pub(crate) struct DocumentListAction;

impl AppAction for DocumentListAction {
    const REJECT_ACTION: &'static str = "document.list.reject";
    const SURFACE: Surface = Surface::Documents;
}

pub(crate) struct DocumentDeleteAction;

impl AppAction for DocumentDeleteAction {
    const REJECT_ACTION: &'static str = "document.delete.reject";
    const SURFACE: Surface = Surface::Documents;
}

pub(crate) struct DocumentRestoreAction;

impl AppAction for DocumentRestoreAction {
    const REJECT_ACTION: &'static str = "document.restore.reject";
    const SURFACE: Surface = Surface::Documents;
}

/// Cursor payload: base64url(JSON) keyset position (created_at, id). Opaque
/// to the client; the query stays app-scoped, so a cursor shared across
/// apps leaks nothing (§2.3).
#[derive(Serialize, Deserialize)]
struct CursorState {
    c: i64,
    i: String,
}

/// List query parameters (§6): filters `collection`, `subject`, `since`,
/// plus `limit` and the opaque `cursor`. `prefix` (§6, marked optional)
/// is deferred until a consumer needs it.
#[derive(Debug, Deserialize)]
struct ListParams {
    collection: Option<String>,
    subject: Option<String>,
    since: Option<i64>,
    limit: Option<i64>,
    cursor: Option<String>,
}

const DEFAULT_PAGE_LIMIT: i64 = 50;
const MAX_PAGE_LIMIT: i64 = 200;
/// Sanity bound for the encoded cursor parameter itself.
const CURSOR_PARAM_MAX: usize = 512;

/// The documents subtree: mounted at `/v1/documents` by the §6 router.
/// Scoped fallbacks cover every non-routed shape (wrong method, extra
/// segments, trailing slash) with the uniform 404, so the surface never
/// becomes a route-or-document oracle (R2-A3 style). The upload route
/// (`upload::upload_document`, R5-B1's own subdomain module) disables
/// axum's default body limit — a static ceiling cannot know the per-app
/// cap (§2.3); the whole-request bound is multer's whole-stream constraint
/// at cap + slack, enforced inside the parser (R5-A1).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/",
            // The `any()` marker (R6-A4/D1-A1): without it axum stamps the
            // routed methods' `Allow` onto wrong-method responses — the
            // same header leak the byte path and the internal routes are
            // pinned against (§1.3 route-miss identity).
            any(gated_fallback)
                .get(list_documents)
                .put(upload::upload_document)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/{doc_id}",
            any(gated_fallback)
                .get(get_document)
                .delete(delete_document),
        )
        .route(
            "/{doc_id}/restore",
            any(gated_fallback).post(restore_document),
        )
        .fallback(gated_fallback)
}

/// §5.7 per-IP documents gate as an extractor (the [`crate::byte_endpoints`]
/// `ByteIpLimit` shape, mirrored so the two surfaces cannot drift): the
/// non-routed shapes under `/v1/documents` run through the same per-IP
/// bucket as the routed handlers before the uniform 404 (R4-A4: no
/// unauthenticated shape on the surface is unlimited).
pub(crate) struct DocumentsIpLimit;

impl FromRequestParts<Arc<AppState>> for DocumentsIpLimit {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        crate::rate_limit::gate_ip(parts, state, Surface::Documents)
            .await
            .map_err(|rejection| *rejection)?;
        Ok(Self)
    }
}

/// The documents surface's gated route-miss 404: per-IP bounded (§5.7),
/// then the uniform body (§2.3 no-existence-leak), no audit rows either
/// way (R2-A4).
pub(crate) async fn gated_fallback(_limit: DocumentsIpLimit) -> Response {
    uniform_not_found()
}

/// `GET /v1/documents/{id}` (§6): metadata — sha256, size, mime,
/// timestamps, home_node. 404 across apps (§2.3). The per-IP gate, the
/// authentication, and the auth-failure reject row live in
/// [`DocIdentity`] (R3-B4).
async fn get_document(
    State(state): State<Arc<AppState>>,
    identity: DocIdentity<DocumentGetAction>,
) -> Result<Response, ApiError> {
    let DocIdentity {
        credential,
        ctx,
        doc_id,
        ..
    } = identity;

    let record = match state
        .store
        .find_live_document_record(&credential.app_id, &doc_id)
        .await?
    {
        Some(record) => record,
        None => {
            reject_row(
                &state,
                &ctx,
                Some(&credential.app_id),
                "document.get.reject",
                None,
                Some(&doc_id),
                "not_found",
            )
            .await;
            return Ok(uniform_not_found());
        }
    };

    // §5.5 fail-closed: the disclosure event must be audited before the
    // metadata leaves the node (the byte-GET rule). The row carries the
    // document's subject_tag (A1 pattern), never the raw subject.
    let subject_tag = audit_subject_tag(&state.signer, &record);
    if let Err(e) = audit(
        &state,
        &ctx,
        Some(&credential.app_id),
        Some(&subject_tag),
        "document.get",
        Some(&record.id),
        "ok",
    )
    .await
    {
        tracing::warn!(error = %e, "metadata GET audit write failed; failing closed (§5.5)");
        return Err(ApiError::Unavailable("service temporarily unavailable"));
    }

    Ok((StatusCode::OK, Json(document_json(&record))).into_response())
}

/// `GET /v1/documents` (§6): cursor-paginated list with `collection`,
/// `subject`, and `since` filters. Audited best-effort (§6 marks only
/// DELETE same-transaction; a lost enumeration row must not fail the
/// response).
async fn list_documents(
    State(state): State<Arc<AppState>>,
    identity: AppIdentity<DocumentListAction>,
    query: Result<Query<ListParams>, QueryRejection>,
) -> Result<Response, ApiError> {
    let AppIdentity {
        credential, ctx, ..
    } = identity;

    let params = match query {
        Ok(Query(params)) => params,
        Err(_) => {
            return Err(bad_list_request(
                &state,
                &ctx,
                &credential.app_id,
                "invalid query parameters",
            )
            .await);
        }
    };
    // Trim before validating/matching (R3-B3): authorize trims `collection`
    // before storing (http.rs), so the same value with surrounding
    // whitespace must find the same documents instead of silently matching
    // nothing.
    let collection = match params.collection.as_deref().map(str::trim) {
        None => None,
        Some(c) if valid_canonical_field(c) => Some(c),
        Some(_) => {
            return Err(bad_list_request(
                &state,
                &ctx,
                &credential.app_id,
                "collection is not acceptable",
            )
            .await);
        }
    };
    // §6 `subject` filter — the same normalization as both write paths
    // (R5-A2, the collection arm's R3-B3 precedent): trimmed before
    // matching and before deriving the tag, so a padded query finds the
    // same documents as the bare one instead of silently matching nothing.
    let subject = match params.subject.as_deref().map(normalize_subject_field) {
        None => None,
        Some(Some(s)) => Some(s),
        Some(None) => {
            return Err(
                bad_list_request(&state, &ctx, &credential.app_id, "subject is required").await,
            );
        }
    };
    if let Some(since) = params.since
        && since < 0
    {
        return Err(bad_list_request(
            &state,
            &ctx,
            &credential.app_id,
            "since must be a unix timestamp",
        )
        .await);
    }
    let limit = match params.limit {
        None => DEFAULT_PAGE_LIMIT,
        Some(limit) if (1..=MAX_PAGE_LIMIT).contains(&limit) => limit,
        Some(_) => {
            return Err(bad_list_request(
                &state,
                &ctx,
                &credential.app_id,
                "limit must be between 1 and 200",
            )
            .await);
        }
    };
    // Keyset position: decoded before the query; a malformed cursor is a
    // bad request, never a silent page restart.
    let after = match params.cursor.as_deref() {
        None => None,
        Some(raw) => match decode_cursor(raw) {
            Some(after) => Some(after),
            None => {
                return Err(
                    bad_list_request(&state, &ctx, &credential.app_id, "invalid cursor").await,
                );
            }
        },
    };

    // §6 `subject` filter matches the stored owner_subject by KIND-EXACT
    // shape: the app-supplied (normalized) subject against kind='raw' rows
    // and its server-derived tag against kind='subject_tag' rows (see
    // ListFilter; R3-A1). The app never sees or computes tags.
    let subject_tag = subject.map(|s| state.signer.subject_tag(s));
    let filter = ListFilter {
        collection,
        subject_raw: subject,
        subject_tag: subject_tag.as_deref(),
        since: params.since,
        after: after.as_ref().map(|(c, i)| (*c, i.as_str())),
    };

    // One extra row decides whether another page exists.
    let page_limit = usize::try_from(limit).expect("limit is bounded by MAX_PAGE_LIMIT");
    let mut page = state
        .store
        .list_documents(&credential.app_id, filter, limit + 1)
        .await?;
    let has_more = page.len() > page_limit;
    page.truncate(page_limit);
    let next_cursor = if has_more {
        Some(encode_cursor(page.last().expect("non-empty page")))
    } else {
        None
    };

    audit_best_effort(
        &state,
        &ctx,
        Some(&credential.app_id),
        subject_tag.as_deref(),
        "document.list",
        None,
        "ok",
    )
    .await;

    let documents: Vec<serde_json::Value> = page.iter().map(document_json).collect();
    Ok((
        StatusCode::OK,
        Json(json!({ "documents": documents, "next_cursor": next_cursor })),
    )
        .into_response())
}

/// `DELETE /v1/documents/{id}` (§6): soft delete. Sets `deleted_at`; the
/// §5.5 audit row commits in the same transaction (§6); the doc_id stays
/// taken (typed 409 on signed-PUT replay, R2-A1); object refs survive for
/// refcounted GC (§3.2). Unknown, foreign, and already-deleted documents
/// all answer the uniform 404 (§2.3 — no existence oracle).
async fn delete_document(
    State(state): State<Arc<AppState>>,
    identity: DocIdentity<DocumentDeleteAction>,
) -> Result<Response, ApiError> {
    let DocIdentity {
        credential,
        ctx,
        doc_id,
        ..
    } = identity;

    // The record supplies the audit row's subject_tag (A1 pattern). A doc
    // that vanishes between this lookup and the UPDATE lands in the
    // NotFound arm — the same uniform 404 either way.
    let record = match state
        .store
        .find_live_document_record(&credential.app_id, &doc_id)
        .await?
    {
        Some(record) => record,
        None => {
            reject_row(
                &state,
                &ctx,
                Some(&credential.app_id),
                "document.delete.reject",
                None,
                Some(&doc_id),
                "not_found",
            )
            .await;
            return Ok(uniform_not_found());
        }
    };
    let subject_tag = audit_subject_tag(&state.signer, &record);
    let deleted_at = util::unix_now();
    let outcome = state
        .store
        .soft_delete_document(
            &credential.app_id,
            &record.id,
            deleted_at,
            crate::manifest::AuditEntry {
                node: &state.config.node_id,
                app_id: Some(&credential.app_id),
                subject_tag: Some(&subject_tag),
                action: "document.delete",
                document_id: Some(&record.id),
                ip: ctx.ip.as_deref(),
                request_id: ctx.request_id.as_deref(),
                result: "ok",
                detail: None,
            },
        )
        .await?;

    match outcome {
        SoftDeleteOutcome::Deleted { deleted_at } => Ok((
            StatusCode::OK,
            Json(json!({ "id": record.id, "deleted_at": deleted_at })),
        )
            .into_response()),
        SoftDeleteOutcome::NotFound => {
            reject_row(
                &state,
                &ctx,
                Some(&credential.app_id),
                "document.delete.reject",
                None,
                Some(&doc_id),
                "not_found",
            )
            .await;
            Ok(uniform_not_found())
        }
    }
}

/// `POST /v1/documents/{id}/restore` (§6 restore): the undo half of the §9
/// Q6 soft-delete window — clears `deleted_at` on the app's own tombstoned
/// row, audited fail-closed in the same transaction
/// ([`crate::manifest::Store::restore_document`], the DELETE rule).
///
/// Visibility (§2.3 no-existence-leak): unknown, foreign-app, LIVE (nothing
/// to restore), and GC-collected documents all answer the same uniform 404 —
/// a 200 on a live foreign row would be an existence oracle the GET/DELETE
/// surfaces deny, and the second of two racing restores loses and answers
/// 404 exactly like a DELETE of an already-deleted row. The grace window
/// needs no separate check here: the tombstone row's existence IS the open
/// window (GC collection removes the row exactly when the window closes).
///
/// GC-race semantics are pinned on [`crate::manifest::Store::restore_document`]
/// (restore wins over a listed-but-uncollected sweep; a collected row is a
/// uniform 404) and exercised in `tests/document_restore.rs`.
async fn restore_document(
    State(state): State<Arc<AppState>>,
    identity: DocIdentity<DocumentRestoreAction>,
) -> Result<Response, ApiError> {
    let DocIdentity {
        credential,
        ctx,
        doc_id,
        ..
    } = identity;

    // The tombstoned row supplies the audit row's subject_tag (A1 pattern,
    // kind-exact). A row that vanishes between this lookup and the UPDATE
    // (a concurrent GC sweep collected it) lands in the NotFound arm — the
    // same uniform 404 either way.
    let record = match state
        .store
        .find_soft_deleted_document_record(&credential.app_id, &doc_id)
        .await?
    {
        Some(record) => record,
        None => {
            reject_row(
                &state,
                &ctx,
                Some(&credential.app_id),
                "document.restore.reject",
                None,
                Some(&doc_id),
                "not_found",
            )
            .await;
            return Ok(uniform_not_found());
        }
    };
    let subject_tag = audit_subject_tag(&state.signer, &record);
    let restored_at = util::unix_now();
    let outcome = state
        .store
        .restore_document(
            &credential.app_id,
            &record.id,
            restored_at,
            crate::manifest::AuditEntry {
                node: &state.config.node_id,
                app_id: Some(&credential.app_id),
                subject_tag: Some(&subject_tag),
                action: "document.restore",
                document_id: Some(&record.id),
                ip: ctx.ip.as_deref(),
                request_id: ctx.request_id.as_deref(),
                result: "ok",
                detail: None,
            },
        )
        .await?;

    match outcome {
        RestoreOutcome::Restored { restored_at } => Ok((
            StatusCode::OK,
            Json(json!({ "id": record.id, "restored_at": restored_at })),
        )
            .into_response()),
        RestoreOutcome::NotFound => {
            reject_row(
                &state,
                &ctx,
                Some(&credential.app_id),
                "document.restore.reject",
                None,
                Some(&doc_id),
                "not_found",
            )
            .await;
            Ok(uniform_not_found())
        }
    }
}

/// Writes the best-effort reject row and returns the 400 for a rejected
/// list query (§5.5): the outcome is fixed, the row records the failed
/// validation.
async fn bad_list_request(
    state: &AppState,
    ctx: &RequestCtx,
    app_id: &str,
    message: &'static str,
) -> ApiError {
    reject_row(
        state,
        ctx,
        Some(app_id),
        "document.list.reject",
        None,
        None,
        "bad_request",
    )
    .await;
    ApiError::BadRequest(message.into())
}

/// Best-effort reject row for a rejection on this surface (§5.5): the
/// outcome is already fixed (fail-closed), so a lost row is a warn, never a
/// changed response. `doc_id` is attacker-controlled on the unauthenticated
/// paths, so it passes through [`util::audit_bounded`]. `subject_tag` must
/// be the DERIVED tag when a raw subject is in hand — never the raw value
/// (§5.5 A1 pattern).
async fn reject_row(
    state: &AppState,
    ctx: &RequestCtx,
    app_id: Option<&str>,
    action: &'static str,
    subject_tag: Option<&str>,
    doc_id: Option<&str>,
    result: &str,
) {
    // §7.5: upload rejects are counted with their reason (the fixed label
    // set in [`crate::metrics::Metrics`]); the other surfaces' reject rows
    // carry no upload metric.
    if action == upload::DocumentUploadAction::REJECT_ACTION {
        state.metrics.upload_rejected(result);
    }
    audit_best_effort(
        state,
        ctx,
        app_id,
        subject_tag,
        action,
        doc_id.and_then(util::audit_bounded),
        result,
    )
    .await;
}

/// §5.5 audit rows correlate by subject_tag, never the raw subject (the A1
/// pattern). Which shape `owner_subject` carries is fixed at WRITE time by
/// the `subject_kind` column (R3-A1 adjudication, migration 0002): byte-path
/// rows (`'subject_tag'`) carry the tag itself and pass through verbatim;
/// app-token upload rows (`'raw'`) store the raw opaque subject (§3.2) and
/// are HMAC-derived here. The value is NEVER shape-guessed — a raw subject
/// that mimics the tag's hex shape is still derived, because its kind says
/// `'raw'`. An unknown (corrupt) kind also derives: the safe failure keeps
/// raw material out of audit rows at worst at the cost of correlation.
fn audit_subject_tag(signer: &Signer, record: &DocumentRecord) -> String {
    audit_subject_tag_for(signer, &record.subject_kind, &record.owner_subject)
}

/// Kind-exact derivation over the raw fields — the same rule as
/// [`audit_subject_tag`] for callers holding a candidate row (GC sweep)
/// rather than a full [`DocumentRecord`]. One copy of the A1 rule.
pub(crate) fn audit_subject_tag_for(
    signer: &Signer,
    subject_kind: &str,
    owner_subject: &str,
) -> String {
    if subject_kind == SubjectKind::SubjectTag.as_str() {
        owner_subject.to_string()
    } else {
        signer.subject_tag(owner_subject)
    }
}

/// §6 metadata body: sha256, size, mime, timestamps, home_node — plus the
/// id/collection/filename context the app needs to correlate. The raw
/// `owner_subject` deliberately stays out of API responses; the app owns
/// that value and filters by it instead (§2.3).
fn document_json(record: &DocumentRecord) -> serde_json::Value {
    json!({
        "id": record.id,
        "collection": record.collection,
        "filename": record.filename,
        "mime": record.mime,
        "size": record.size,
        "sha256": record.sha256,
        "home_node": record.home_node,
        "created_at": record.created_at,
    })
}

fn encode_cursor(record: &DocumentRecord) -> String {
    let state = CursorState {
        c: record.created_at,
        i: record.id.clone(),
    };
    // serde_json over (i64, String) cannot fail.
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&state).expect("cursor serializes"))
}

/// Decodes and bounds the client-supplied cursor: it only ever becomes a
/// keyset bind, and the id must satisfy the shared canonical-field policy
/// (§5.2) — the same bound every other canonical field carries (R3-B2), so
/// an oversized or crafted value cannot bloat queries. Returns the
/// `(created_at, id)` position.
fn decode_cursor(raw: &str) -> Option<(i64, String)> {
    if raw.is_empty() || raw.len() > CURSOR_PARAM_MAX {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    let state: CursorState = serde_json::from_slice(&bytes).ok()?;
    valid_canonical_field(&state.i).then_some((state.c, state.i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_the_keyset_position() {
        let record = DocumentRecord {
            id: "01JDOC".into(),
            app_id: "app_x".into(),
            collection: None,
            owner_subject: "tag".into(),
            subject_kind: "subject_tag".into(),
            filename: "f.txt".into(),
            mime: "text/plain".into(),
            size: 1,
            sha256: "aa".into(),
            home_node: "n1".into(),
            created_at: 1_700_000_000,
        };
        let encoded = encode_cursor(&record);
        assert_eq!(
            decode_cursor(&encoded),
            Some((1_700_000_000, "01JDOC".into()))
        );
    }

    #[test]
    fn malformed_cursors_are_rejected() {
        assert_eq!(decode_cursor(""), None, "empty");
        assert_eq!(decode_cursor("!!!not-base64"), None);
        assert_eq!(decode_cursor(&URL_SAFE_NO_PAD.encode(b"not json")), None);
        // Valid JSON, wrong shape.
        let wrong = URL_SAFE_NO_PAD.encode(br#"{"c":"x","i":1}"#);
        assert_eq!(decode_cursor(&wrong), None);
        // Bound-sanitized id.
        let bad_id = URL_SAFE_NO_PAD.encode(br#"{"c":1,"i":"with|pipe"}"#);
        assert_eq!(decode_cursor(&bad_id), None);
        let long = URL_SAFE_NO_PAD.encode(format!(r#"{{"c":1,"i":"{}"}}"#, "a".repeat(129)));
        assert_eq!(decode_cursor(&long), None, "overlong id");
        // Overlong parameter.
        assert_eq!(decode_cursor(&format!("a{}", "a".repeat(600))), None);
    }

    /// The tag-derivation guard (R3-A1 write-time adjudication): the
    /// `subject_kind` column decides — `'subject_tag'` rows pass through
    /// verbatim, `'raw'` rows are HMAC-derived, and a raw subject that
    /// mimics the tag's exact hex shape is STILL derived because its kind
    /// says raw. No read-time shape guessing anywhere.
    #[test]
    fn audit_subject_tag_follows_the_record_kind() {
        let signer = Signer::new(
            crate::signing::SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            None,
            crate::signing::SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            crate::signing::TTL_MAX_HARD_CAP_SECS,
        );
        let tag = signer.subject_tag("household:1");
        let record = |subject: &str, kind: &str| DocumentRecord {
            id: "01JDOC".into(),
            app_id: "app_x".into(),
            collection: None,
            owner_subject: subject.into(),
            subject_kind: kind.into(),
            filename: "f.txt".into(),
            mime: "text/plain".into(),
            size: 1,
            sha256: "aa".into(),
            home_node: "n1".into(),
            created_at: 1,
        };

        // Byte-path row: the stored value IS the tag — used verbatim.
        assert_eq!(
            audit_subject_tag(&signer, &record(&tag, "subject_tag")),
            tag
        );
        // App-token upload row: the raw subject is derived, never copied.
        assert_eq!(
            audit_subject_tag(&signer, &record("household:1", "raw")),
            tag
        );
        assert_ne!(
            audit_subject_tag(&signer, &record("household:1", "raw")),
            "household:1"
        );
        // R3-A1 adversarial case: a raw subject with the tag's EXACT hex
        // shape (16 lowercase hex chars) is derived, never copied verbatim.
        let mimic = "0123456789abcdef";
        assert_eq!(
            audit_subject_tag(&signer, &record(mimic, "raw")),
            signer.subject_tag(mimic)
        );
        assert_ne!(audit_subject_tag(&signer, &record(mimic, "raw")), mimic);
        // An unknown (corrupt) kind derives too — the safe failure keeps
        // raw material out of audit rows.
        assert_eq!(
            audit_subject_tag(&signer, &record("household:2", "bogus")),
            signer.subject_tag("household:2")
        );
    }
}
