//! App-token documents surface (DESIGN.md §2.3, §3.2, §5.5, §6): the CRUD
//! endpoints (list, get metadata, soft-delete) and the server-side upload
//! (`PUT /v1/documents`, the adapter path). Its own HTTP subdomain (the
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

use axum::extract::multipart::{Field, MultipartRejection};
use axum::extract::rejection::QueryRejection;
use axum::extract::{DefaultBodyLimit, Multipart, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app_auth::{AppAction, AppIdentity, DocIdentity};
use crate::audit::{audit, audit_best_effort};
use crate::canonical::{normalize_sha256_field, valid_canonical_field};
use crate::error::{ApiError, uniform_404, uniform_not_found};
use crate::http::AppState;
use crate::manifest::{
    AppCredential, AuditEntry, DocumentRecord, ListFilter, NewDocument, SoftDeleteOutcome,
    StoreError, SubjectKind,
};
use crate::rate_limit::Surface;
use crate::signing::Signer;
use crate::storage::{ObjectError, SNIFF_HEAD_BYTES};
use crate::upload::{
    DeclaredRejection, UploadCap, content_length_exceeds, content_mismatches, digest_mismatches,
    resolve_declared, resolve_upload_cap,
};
use crate::util;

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

pub(crate) struct DocumentUploadAction;

impl AppAction for DocumentUploadAction {
    const REJECT_ACTION: &'static str = "document.upload.reject";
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
/// disables axum's default body limit — the per-object cap is per-app
/// (§2.3) and enforced by the Content-Length pre-check and streaming
/// ([`crate::upload`], the byte-path plumbing).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/",
            get(list_documents)
                .put(upload_document)
                .fallback(uniform_404)
                .layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/{doc_id}",
            get(get_document)
                .delete(delete_document)
                .fallback(uniform_404),
        )
        .fallback(uniform_404)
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
        ip,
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
                Some(&credential.app_id),
                "document.get.reject",
                None,
                Some(&doc_id),
                &ip,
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
        Some(&credential.app_id),
        Some(&subject_tag),
        "document.get",
        Some(&record.id),
        Some(&ip),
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
    let AppIdentity { credential, ip, .. } = identity;

    let params = match query {
        Ok(Query(params)) => params,
        Err(_) => {
            return Err(bad_list_request(
                &state,
                &credential.app_id,
                &ip,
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
                &credential.app_id,
                &ip,
                "collection is not acceptable",
            )
            .await);
        }
    };
    let subject = match params.subject.as_deref() {
        None => None,
        Some(s) if !s.trim().is_empty() => Some(s),
        Some(_) => {
            return Err(
                bad_list_request(&state, &credential.app_id, &ip, "subject is required").await,
            );
        }
    };
    if let Some(since) = params.since
        && since < 0
    {
        return Err(bad_list_request(
            &state,
            &credential.app_id,
            &ip,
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
                &credential.app_id,
                &ip,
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
                    bad_list_request(&state, &credential.app_id, &ip, "invalid cursor").await,
                );
            }
        },
    };

    // §6 `subject` filter matches the stored owner_subject in either shape
    // it can take: the raw subject and its derived subject_tag (see
    // ListFilter). The tag is computed server-side from the app-supplied
    // subject — the app never sees or computes tags.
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
        Some(&credential.app_id),
        subject_tag.as_deref(),
        "document.list",
        None,
        Some(&ip),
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
        ip,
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
                Some(&credential.app_id),
                "document.delete.reject",
                None,
                Some(&doc_id),
                &ip,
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
                ip: Some(&ip),
                result: "ok",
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
                Some(&credential.app_id),
                "document.delete.reject",
                None,
                Some(&doc_id),
                &ip,
                "not_found",
            )
            .await;
            Ok(uniform_not_found())
        }
    }
}

/// The multipart upload contract (§6: "Server-side multipart upload —
/// for app-backend transfers (adapter path). Same hardening as the
/// signed-PUT path. Returns document metadata."): `multipart/form-data`
/// with the metadata fields `subject` (required), `collection` and
/// `sha256` (optional) followed by the `file` part carrying the bytes.
/// Metadata fields are bounded, last value wins, unknown fields are drained
/// and ignored; the file part is the FIRST `file` field and must declare a
/// content type (the sniff reference, §5.3) and may carry a filename
/// (sanitized to a basename like the byte path, §5.3).
const FILE_FIELD: &str = "file";
/// Per-metadata-field read bound: a malicious or buggy client must not
/// buffer unbounded field values while the metadata is located.
const METADATA_FIELD_MAX: usize = 4096;
/// Bound for the stored raw subject (§1: opaque, app-owned; §3.2). Matches
/// the repo's audit-bounding vocabulary (§5.5): identifiers that cannot
/// bloat rows are also identifiers that cannot bloat the manifest.
const SUBJECT_MAX_BYTES: usize = 128;

/// `PUT /v1/documents` (§6): app-token server-side upload — the record AND
/// its bytes in one flow. Order: auth + per-IP gate (extractor) → per-object
/// cap (§2.3) → Content-Length pre-check (§5.3, before the body) → multipart
/// metadata → §5.7 per-subject upload bucket → file streaming (per-chunk
/// cap, §5.3) → magic-byte sniff (§5.3, reject 415 never override) →
/// declared-digest verification (§6 `sha256?`) → manifest + object_refs +
/// audit in ONE transaction (record_upload — the byte path's fail-closed
/// rule, not weakened).
///
/// The subject is stored RAW (§3.2) with `subject_kind = 'raw'` — the
/// write-time raw-vs-tag disambiguation (R3-A1 adjudication, migration
/// 0002) — and never enters URLs or audit rows: the success row carries the
/// HMAC-derived subject_tag (A1 pattern), keyed the same as the signed-PUT
/// path so both upload surfaces draw one §5.7 per-subject budget.
async fn upload_document(
    State(state): State<Arc<AppState>>,
    identity: AppIdentity<DocumentUploadAction>,
    headers: HeaderMap,
    multipart: Result<Multipart, MultipartRejection>,
) -> Response {
    let AppIdentity { credential, ip, .. } = identity;

    // Per-object upload cap (§2.3) — resolved before any body byte is read
    // so the Content-Length pre-check can run first (§5.3), exactly as the
    // byte path orders it. A vanished credential row is corrupt state →
    // fail closed.
    let cap = match resolve_upload_cap(&state, &credential.app_id).await {
        Ok(UploadCap::Ok(cap)) => cap,
        Ok(UploadCap::AppUnknown) => {
            tracing::error!(app_id = %credential.app_id, "credential row missing at upload");
            upload_reject_row(&state, &credential.app_id, None, &ip, "app_unknown").await;
            return ApiError::Unavailable("service temporarily unavailable").into_response();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // §5.3: size cap enforced on Content-Length *before* reading the body.
    // The multipart length covers metadata + boundaries + file, so this
    // pre-check is conservative; the exact file bound is the streaming cap.
    if content_length_exceeds(&headers, cap) {
        upload_reject_row(&state, &credential.app_id, None, &ip, "too_large").await;
        return ApiError::PayloadTooLarge("size exceeds the upload cap").into_response();
    }

    let mut multipart = match multipart {
        Ok(multipart) => multipart,
        Err(_) => {
            return upload_reject_bad_request(
                &state,
                &credential.app_id,
                None,
                &ip,
                "expected a multipart/form-data body",
            )
            .await;
        }
    };

    // Walk the multipart fields: bounded metadata first; the FIRST `file`
    // part starts the store phase (the contract pins metadata BEFORE the
    // file part, so the accumulated metadata is complete the moment the
    // file part appears). A multipart Field borrows the parser, so it
    // cannot outlive this loop iteration — the store phase is a tail call
    // from exactly here, and metadata fields after `file` are never read.
    let mut subject: Option<String> = None;
    let mut collection: Option<String> = None;
    let mut declared_sha: Option<String> = None;
    loop {
        match multipart.next_field().await {
            Ok(Some(field)) => match field.name() {
                Some(FILE_FIELD) => {
                    return store_uploaded_file(
                        &state,
                        &credential,
                        &ip,
                        cap,
                        field,
                        UploadMetadata {
                            subject,
                            collection,
                            declared_sha,
                        },
                    )
                    .await;
                }
                Some("subject") => match read_bounded_text(field).await {
                    Some(value) => subject = Some(value),
                    None => {
                        return upload_reject_bad_request(
                            &state,
                            &credential.app_id,
                            None,
                            &ip,
                            "multipart metadata is malformed or oversized",
                        )
                        .await;
                    }
                },
                Some("collection") => match read_bounded_text(field).await {
                    Some(value) => collection = Some(value),
                    None => {
                        return upload_reject_bad_request(
                            &state,
                            &credential.app_id,
                            None,
                            &ip,
                            "multipart metadata is malformed or oversized",
                        )
                        .await;
                    }
                },
                Some("sha256") => match read_bounded_text(field).await {
                    Some(value) => declared_sha = Some(value),
                    None => {
                        return upload_reject_bad_request(
                            &state,
                            &credential.app_id,
                            None,
                            &ip,
                            "multipart metadata is malformed or oversized",
                        )
                        .await;
                    }
                },
                // Unknown fields are drained (bounded) and ignored.
                _ => {
                    if read_bounded_text(field).await.is_none() {
                        return upload_reject_bad_request(
                            &state,
                            &credential.app_id,
                            None,
                            &ip,
                            "multipart metadata is malformed or oversized",
                        )
                        .await;
                    }
                }
            },
            Ok(None) => break,
            Err(_) => {
                return upload_reject_bad_request(
                    &state,
                    &credential.app_id,
                    None,
                    &ip,
                    "malformed multipart body",
                )
                .await;
            }
        }
    }

    // No `file` part ever arrived.
    upload_reject_bad_request(
        &state,
        &credential.app_id,
        None,
        &ip,
        "the file part is required",
    )
    .await
}

/// Metadata accumulated from the multipart fields before the `file` part
/// (the upload contract pins metadata BEFORE the file part). Each field is
/// the last value seen; unknown fields are drained and ignored.
struct UploadMetadata {
    subject: Option<String>,
    collection: Option<String>,
    declared_sha: Option<String>,
}

/// The store phase of `PUT /v1/documents`, running from the `file` part on:
/// validates the accumulated metadata, draws the §5.7 per-subject upload
/// bucket, streams the part through the same hardening as the signed-PUT
/// path (§5.3: per-chunk cap, magic-byte sniff, digest verification), and
/// commits documents + object_refs + audit in one transaction (§3.2, §5.5
/// fail-closed).
async fn store_uploaded_file(
    state: &AppState,
    credential: &AppCredential,
    ip: &str,
    cap: u64,
    mut file: Field<'_>,
    metadata: UploadMetadata,
) -> Response {
    let UploadMetadata {
        subject,
        collection,
        declared_sha,
    } = metadata;
    // Subject (§1 opaque, §3.2 stored raw): trimmed, non-empty, bounded,
    // control-free. A control-bearing or oversized identifier is a client
    // error — nothing is stored.
    let subject = match subject.as_deref().map(str::trim) {
        Some(s)
            if !s.is_empty()
                && s.len() <= SUBJECT_MAX_BYTES
                && !s.chars().any(char::is_control) =>
        {
            s.to_string()
        }
        _ => {
            return upload_reject_bad_request(
                state,
                &credential.app_id,
                None,
                ip,
                "subject is required (non-empty, at most 128 bytes, no control characters)",
            )
            .await;
        }
    };
    // §5.5: the derived tag keys the upload bucket and the audit rows — the
    // raw subject never does (A1 pattern; the signed path keys on the same
    // tag, so one subject draws one budget across both paths).
    let subject_tag = state.signer.subject_tag(&subject);

    // `collection` rides the same canonical-field policy as authorize
    // (§2.4/§5.2): one bound for one stored label.
    let collection = match collection.as_deref().map(str::trim) {
        None => None,
        Some(c) if valid_canonical_field(c) => Some(c.to_string()),
        Some(_) => {
            return upload_reject_bad_request(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ip,
                "collection is not acceptable",
            )
            .await;
        }
    };
    // §6 upload descriptor `sha256?`: normalized 64-hex, verified against
    // the computed digest after streaming.
    let declared_sha = match declared_sha.as_deref().map(str::trim) {
        None => None,
        Some(s) => match normalize_sha256_field(s) {
            Some(digest) => Some(digest),
            None => {
                return upload_reject_bad_request(
                    state,
                    &credential.app_id,
                    Some(&subject_tag),
                    ip,
                    "sha256 must be a 64-character hex digest",
                )
                .await;
            }
        },
    };

    // §5.7: per-subject upload bucket (default 20/min, matching RumaQ's
    // vault) — after the subject is verified, before any object work. A
    // tripped bucket is a bare typed 429 with Retry-After, no audit row
    // (R2-A4).
    if let Err(retry_after) = state
        .limiter
        .check_upload_subject(&subject_tag, util::unix_now())
    {
        return ApiError::TooManyRequests(retry_after).into_response();
    }

    // §5.3 allowlist: the file part's declared type must be acceptable
    // before the bytes are streamed. R2-B1: the classified kind's canonical
    // value is what gets recorded.
    let (declared, mime) = match resolve_declared(file.content_type()) {
        Ok(resolved) => resolved,
        Err(DeclaredRejection::Missing) => {
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ip,
                "missing_content_type",
            )
            .await;
            return ApiError::BadRequest("the file part must declare a content type".into())
                .into_response();
        }
        Err(DeclaredRejection::Unsupported) => {
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ip,
                "unsupported_media_type",
            )
            .await;
            return ApiError::UnsupportedMediaType("unsupported media type").into_response();
        }
    };

    // §5.3: filenames stripped to sanitized basenames; the part may omit
    // one (the byte path's fallback applies).
    let filename = file
        .file_name()
        .map(util::sanitize_filename)
        .unwrap_or_else(|| util::FALLBACK_FILENAME.to_string());

    // Stream the file part into the object store: cap enforced per chunk
    // (§5.3 "again while streaming"), sha256 computed on the way, no full
    // buffering (§2.4); the head is collected for the sniff.
    let mut writer = match state.objects.writer(cap).await {
        Ok(writer) => writer,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let mut head: Vec<u8> = Vec::new();
    loop {
        match file.chunk().await {
            Ok(Some(chunk)) => {
                if head.len() < SNIFF_HEAD_BYTES {
                    let take = (SNIFF_HEAD_BYTES - head.len()).min(chunk.len());
                    head.extend_from_slice(&chunk[..take]);
                }
                if let Err(e) = writer.write(&chunk).await {
                    return match e {
                        ObjectError::TooLarge => {
                            upload_reject_row(
                                state,
                                &credential.app_id,
                                Some(&subject_tag),
                                ip,
                                "too_large",
                            )
                            .await;
                            return ApiError::PayloadTooLarge("size exceeds the upload cap")
                                .into_response();
                        }
                        other => ApiError::from(other).into_response(),
                    };
                }
            }
            Ok(None) => break,
            Err(_) => {
                tracing::warn!("multipart file part error mid-upload");
                return ApiError::BadRequest("upload body was unreadable".into()).into_response();
            }
        }
    }

    // §5.3: magic-byte sniff vs declared mime — mismatch → reject (415),
    // never override. Checked before publish so nothing lands in the object
    // store for a rejected upload.
    if content_mismatches(declared, &head) {
        upload_reject_row(
            state,
            &credential.app_id,
            Some(&subject_tag),
            ip,
            "content_mismatch",
        )
        .await;
        return ApiError::UnsupportedMediaType("content does not match the declared type")
            .into_response();
    }

    let stored = match writer.finish().await {
        Ok(stored) => stored,
        Err(ObjectError::Empty) => {
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ip,
                "empty_body",
            )
            .await;
            return ApiError::BadRequest("upload body is empty".into()).into_response();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // §6 upload descriptor `sha256?`: the computed digest must match the
    // app-declared one.
    if digest_mismatches(declared_sha.as_deref(), &stored.sha256) {
        upload_reject_row(
            state,
            &credential.app_id,
            Some(&subject_tag),
            ip,
            "sha_mismatch",
        )
        .await;
        return ApiError::BadRequest("content does not match the declared digest".into())
            .into_response();
    }

    // §3.2 + §5.5 fail-closed: documents + object_refs + audit commit in ONE
    // transaction (record_upload — the byte path's rule, not weakened). The
    // documents PK is the replay guard (R2-A1); a duplicate is impossible in
    // practice (fresh ULID, §4.1) but stays a typed conflict, never a 500.
    let doc_id = ulid::Ulid::new().to_string();
    let created_at = util::unix_now();
    let new_doc = NewDocument {
        id: &doc_id,
        app_id: &credential.app_id,
        collection: collection.as_deref(),
        owner_subject_tag: &subject,
        owner_subject_kind: SubjectKind::Raw,
        filename: &filename,
        mime: &mime,
        size: i64::try_from(stored.size).unwrap_or(i64::MAX),
        sha256: &stored.sha256,
        home_node: &state.config.node_id,
        created_at,
    };
    let audit_entry = AuditEntry {
        node: &state.config.node_id,
        app_id: Some(&credential.app_id),
        subject_tag: Some(&subject_tag),
        action: "document.upload",
        document_id: Some(&doc_id),
        ip: Some(ip),
        result: "ok",
    };
    if let Err(e) = state.store.record_upload(new_doc, audit_entry).await {
        return match e {
            StoreError::DuplicateDocument => {
                upload_reject_row(
                    state,
                    &credential.app_id,
                    Some(&subject_tag),
                    ip,
                    "conflict",
                )
                .await;
                ApiError::Conflict("document already exists").into_response()
            }
            other => {
                tracing::error!(error = %other, "upload manifest write failed");
                ApiError::from(other).into_response()
            }
        };
    }

    // §6: "Returns document metadata" — the same body
    // `GET /v1/documents/{id}` serves. The raw subject stays out of API
    // responses (§2.3: the app owns that value and filters by it).
    let record = DocumentRecord {
        id: doc_id,
        app_id: credential.app_id.clone(),
        collection,
        owner_subject: subject,
        subject_kind: SubjectKind::Raw.as_str().to_string(),
        filename,
        mime,
        size: i64::try_from(stored.size).unwrap_or(i64::MAX),
        sha256: stored.sha256,
        home_node: state.config.node_id.clone(),
        created_at,
    };
    (StatusCode::CREATED, Json(document_json(&record))).into_response()
}

/// Best-effort reject row for the upload surface (§5.5): the outcome is
/// already fixed, so a lost row is a warn, never a changed response.
/// `subject_tag` is the DERIVED tag once the subject is in hand — never the
/// raw subject (A1 pattern). The caller returns the typed response (4xx
/// statuses differ per rejection; only the row is common).
async fn upload_reject_row(
    state: &AppState,
    app_id: &str,
    subject_tag: Option<&str>,
    ip: &str,
    result: &'static str,
) {
    reject_row(
        state,
        Some(app_id),
        DocumentUploadAction::REJECT_ACTION,
        subject_tag,
        None,
        ip,
        result,
    )
    .await;
}

/// The reject row plus the typed 400 for a rejected upload request — the
/// common shape (every metadata/validation rejection answers one).
async fn upload_reject_bad_request(
    state: &AppState,
    app_id: &str,
    subject_tag: Option<&str>,
    ip: &str,
    message: &'static str,
) -> Response {
    upload_reject_row(state, app_id, subject_tag, ip, "bad_request").await;
    ApiError::BadRequest(message.into()).into_response()
}

/// Reads one multipart metadata field fully, bounded: `None` when the field
/// exceeds [`METADATA_FIELD_MAX`], is not UTF-8, or the body errors — all
/// client faults answered with the same 400. Unknown fields are drained
/// through this too so the parser stays consistent.
async fn read_bounded_text(field: Field<'_>) -> Option<String> {
    let mut field = field;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() + chunk.len() > METADATA_FIELD_MAX {
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    String::from_utf8(buf).ok()
}

/// Writes the best-effort reject row and returns the 400 for a rejected
/// list query (§5.5): the outcome is fixed, the row records the failed
/// validation.
async fn bad_list_request(
    state: &AppState,
    app_id: &str,
    ip: &str,
    message: &'static str,
) -> ApiError {
    reject_row(
        state,
        Some(app_id),
        "document.list.reject",
        None,
        None,
        ip,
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
    app_id: Option<&str>,
    action: &'static str,
    subject_tag: Option<&str>,
    doc_id: Option<&str>,
    ip: &str,
    result: &str,
) {
    audit_best_effort(
        state,
        app_id,
        subject_tag,
        action,
        doc_id.and_then(util::audit_bounded),
        Some(ip),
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
    if record.subject_kind == SubjectKind::SubjectTag.as_str() {
        record.owner_subject.clone()
    } else {
        signer.subject_tag(&record.owner_subject)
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
