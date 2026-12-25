//! `PUT /v1/documents` (DESIGN.md §6) — the app-token server-side upload:
//! the record AND its bytes in one flow, for app-backend transfers (the
//! §8 Mode-A adapter path). Extracted from `documents.rs` (R5-B1): a
//! self-contained HTTP subdomain in the byte_endpoints precedent — own
//! route, own extractor vocabulary, own §5.5 reject labels — sharing the
//! parent's router, audit helpers, and response types.
//!
//! Contract (§6: "Server-side multipart upload — same hardening as the
//! signed-PUT path. Returns document metadata."): `multipart/form-data`
//! with the metadata fields `subject` (required), `collection` and
//! `sha256` (optional) followed by the `file` part carrying the bytes.
//! Metadata fields are bounded (per field and per part count), last value
//! wins, unknown fields are drained and ignored; the file part is the
//! FIRST `file` field and must declare a content type (the sniff
//! reference, §5.3) and may carry a filename (sanitized to a basename
//! like the byte path, §5.3). Metadata fields must precede the file part
//! (standard form ordering) — metadata after `file` is never read, and a
//! request whose metadata is incomplete when `file` arrives is a typed
//! 400 (R5-A4 pins all three shapes).
//!
//! Bounding (R5-A1 — the metadata region must never buffer unbounded):
//! the WHOLE request is capped at the resolved per-object cap plus
//! [`METADATA_SLACK`] via multer's whole-stream limit — enforced per
//! chunk inside the parser *before* buffering, so a chunked/HTTP-2
//! request with no `Content-Length` (which the §5.3 CL pre-check cannot
//! judge) hits a hard byte ceiling at the body layer, before any
//! boundary is even found. On top of that, [`MAX_PARTS`] bounds the
//! field walk (multer has no max-fields constraint) and
//! [`read_bounded_text`] bounds each metadata field. §5.3's "again while
//! streaming" stays exact for the file part: the per-chunk writer cap is
//! the per-object cap, strictly under the whole-request ceiling.
//!
//! Flow: auth + per-IP gate (extractor) → per-object cap (§2.3) →
//! Content-Length pre-check (§5.3, before the body) → whole-request
//! boundary parse + constrained multipart → metadata walk (bounded) →
//! §5.7 per-subject upload bucket → file streaming (per-chunk cap, §5.3)
//! → magic-byte sniff (§5.3, reject 415 never override) → declared-digest
//! verification (§6 `sha256?`) → manifest + object_refs + audit in ONE
//! transaction (`record_upload` — the byte path's fail-closed rule, not
//! weakened).
//!
//! The subject is stored RAW (§3.2) with `subject_kind = 'raw'` — the
//! write-time raw-vs-tag disambiguation (R3-A1 adjudication, migration
//! 0002) — and never enters URLs or audit rows: the success row carries
//! the HMAC-derived subject_tag (A1 pattern). The subject runs through
//! the ONE normalization shared with `/v1/authorize` and the list filter
//! (R5-A2); the §5.7 bucket is keyed `(app_id, subject_tag)` so both
//! upload paths draw one per-subject budget within an app, never across
//! apps (R5-A3).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::{AppAction, document_json, reject_row};
use crate::app_auth::AppIdentity;
use crate::audit::RequestCtx;
use crate::canonical::{normalize_sha256_field, normalize_subject_field, valid_canonical_field};
use crate::error::ApiError;
use crate::http::AppState;
use crate::manifest::{
    AppCredential, AuditEntry, DocumentRecord, NewDocument, StoreError, SubjectKind,
};
use crate::rate_limit::Surface;
use crate::storage::{ObjectError, SNIFF_HEAD_BYTES};
use crate::upload::{
    DeclaredRejection, UploadCap, content_length_exceeds, content_mismatches, digest_mismatches,
    resolve_declared, resolve_upload_cap,
};
use crate::util;

/// R5-B4 marker: the upload's reject-row action (§5.5) and its §5.7
/// per-IP surface for the [`crate::app_auth`] identity extractor.
pub(crate) struct DocumentUploadAction;

impl AppAction for DocumentUploadAction {
    const REJECT_ACTION: &'static str = "document.upload.reject";
    const SURFACE: Surface = Surface::Documents;
}

const FILE_FIELD: &str = "file";
/// Per-metadata-field read bound: a malicious or buggy client must not
/// buffer unbounded field values while the metadata is located.
const METADATA_FIELD_MAX: usize = 4096;
/// Whole-request headroom above the per-object cap (R5-A1): covers
/// multipart framing and the bounded metadata region — at
/// [`MAX_PARTS`] × [`METADATA_FIELD_MAX`] plus per-part framing it is
/// unreachable by well-formed requests, so only the streaming cap (the
/// per-object cap, strictly lower) ever governs an honest upload.
const METADATA_SLACK: u64 = 1024 * 1024;
/// Part-count bound for the field walk (R5-A1): multer has no max-fields
/// constraint, so the loop counts every part — metadata, unknown (drained),
/// and the file — and rejects past the bound instead of pinning the
/// connection on a flood of tiny parts.
const MAX_PARTS: usize = 64;

/// `PUT /v1/documents` (§6): see the module docs for the full contract and
/// bounding story.
pub(crate) async fn upload_document(
    State(state): State<Arc<AppState>>,
    identity: AppIdentity<DocumentUploadAction>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let AppIdentity {
        credential, ctx, ..
    } = identity;

    // §7.3/§7.5: above the disk watermark the upload is refused before any
    // body byte or manifest work — a full disk is a clean 503 with its
    // audit row, not a half-written object and a 500 storm.
    if state.disk.exceeded() {
        upload_reject_row(
            &state,
            &credential.app_id,
            None,
            &ctx,
            "disk_over_watermark",
        )
        .await;
        return ApiError::Unavailable("service temporarily unavailable").into_response();
    }

    // Per-object upload cap (§2.3) — resolved before any body byte is read
    // so the Content-Length pre-check can run first (§5.3), exactly as the
    // byte path orders it. A vanished credential row is corrupt state →
    // fail closed.
    let cap = match resolve_upload_cap(&state, &credential.app_id).await {
        Ok(UploadCap::Ok(cap)) => cap,
        Ok(UploadCap::AppUnknown) => {
            tracing::error!(app_id = %credential.app_id, "credential row missing at upload");
            upload_reject_row(&state, &credential.app_id, None, &ctx, "app_unknown").await;
            return ApiError::Unavailable("service temporarily unavailable").into_response();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // §5.3: size cap enforced on Content-Length *before* reading the body.
    // The multipart length covers metadata + boundaries + file, so this
    // pre-check is conservative; requests WITHOUT a Content-Length
    // (chunked, HTTP/2) are bounded instead by the whole-stream constraint
    // below (R5-A1).
    if content_length_exceeds(&headers, cap) {
        upload_reject_row(&state, &credential.app_id, None, &ctx, "too_large").await;
        return ApiError::PayloadTooLarge("size exceeds the upload cap").into_response();
    }

    // R5-A1: the whole request is capped at the parser level — per-object
    // cap + metadata slack — so even a header-less stream cannot buffer
    // unbounded bytes while awaiting the first boundary (multer enforces
    // the limit per chunk, before extending its buffer). The exact file
    // bound stays the per-chunk writer cap (§5.3).
    // Boundary parsing is multer's own (`parse_boundary`, the parser axum's
    // extractor uses): a non-multipart content type, a missing header, or a
    // missing boundary are one client fault — the same 400 as every other
    // malformed-body shape.
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let boundary = match content_type.map(multer::parse_boundary) {
        Some(Ok(boundary)) => boundary,
        Some(Err(_)) | None => {
            return upload_reject_bad_request(
                &state,
                &credential.app_id,
                None,
                &ctx,
                "expected a multipart/form-data body with a boundary",
            )
            .await;
        }
    };
    let whole_request_cap = cap.saturating_add(METADATA_SLACK);
    let mut multipart = multer::Multipart::with_constraints(
        request.into_body().into_data_stream(),
        boundary,
        multer::Constraints::new()
            .size_limit(multer::SizeLimit::new().whole_stream(whole_request_cap)),
    );

    // Walk the multipart fields: bounded metadata first; the FIRST `file`
    // part starts the store phase (the contract pins metadata BEFORE the
    // file part, so the accumulated metadata is complete the moment the
    // file part appears). A multipart Field borrows the parser, so it
    // cannot outlive this loop iteration — the store phase is a tail call
    // from exactly here, and metadata fields after `file` are never read.
    let mut subject: Option<String> = None;
    let mut collection: Option<String> = None;
    let mut declared_sha: Option<String> = None;
    for part in 1.. {
        if part > MAX_PARTS {
            upload_reject_row(&state, &credential.app_id, None, &ctx, "too_many_parts").await;
            return ApiError::BadRequest("too many multipart parts".into()).into_response();
        }
        match multipart.next_field().await {
            Ok(Some(field)) => {
                // The name is owned before the field moves into its reader:
                // a multipart Field borrows the parser, and the match arms
                // below consume it.
                let name = field.name().map(str::to_owned);
                match name.as_deref() {
                    Some(FILE_FIELD) => {
                        return store_uploaded_file(
                            &state,
                            &credential,
                            &ctx,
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
                    // R5-B3: one bounded-read arm for the three metadata
                    // fields; only the assignment differs.
                    Some(name @ ("subject" | "collection" | "sha256")) => {
                        let value = match read_bounded_text(field).await {
                            Some(value) => value,
                            None => {
                                return upload_reject_bad_request(
                                    &state,
                                    &credential.app_id,
                                    None,
                                    &ctx,
                                    "multipart metadata is malformed or oversized",
                                )
                                .await;
                            }
                        };
                        match name {
                            "subject" => subject = Some(value),
                            "collection" => collection = Some(value),
                            _ => declared_sha = Some(value),
                        }
                    }
                    // Unknown fields are drained (bounded) and ignored.
                    _ => {
                        if read_bounded_text(field).await.is_none() {
                            return upload_reject_bad_request(
                                &state,
                                &credential.app_id,
                                None,
                                &ctx,
                                "multipart metadata is malformed or oversized",
                            )
                            .await;
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(e) => return multipart_reject(&state, &credential.app_id, None, &ctx, &e).await,
        }
    }

    // No `file` part ever arrived.
    upload_reject_bad_request(
        &state,
        &credential.app_id,
        None,
        &ctx,
        "the file part is required",
    )
    .await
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
    ctx: &RequestCtx,
    cap: u64,
    mut file: multer::Field<'_>,
    metadata: UploadMetadata,
) -> Response {
    let UploadMetadata {
        subject,
        collection,
        declared_sha,
    } = metadata;
    // Subject (§1 opaque, §3.2 stored raw): the ONE normalization shared
    // with authorize and the list filter (R5-A2) — trimmed, non-empty,
    // bounded, control-free. A control-bearing or oversized identifier is a
    // client error — nothing is stored.
    let subject = match subject.as_deref().and_then(normalize_subject_field) {
        Some(s) => s.to_string(),
        None => {
            return upload_reject_bad_request(
                state,
                &credential.app_id,
                None,
                ctx,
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
                ctx,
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
                    ctx,
                    "sha256 must be a 64-character hex digest",
                )
                .await;
            }
        },
    };

    // §5.7: per-subject upload bucket (default 20/min, matching RumaQ's
    // vault) — after the subject is verified, before any object work. Keyed
    // (app_id, subject_tag): one per-subject budget across both upload
    // paths within this app, never across apps (R5-A3). A tripped bucket is
    // a bare typed 429 with Retry-After, no audit row (R2-A4).
    if let Err(retry_after) =
        state
            .limiter
            .check_upload_subject(&credential.app_id, &subject_tag, util::unix_now())
    {
        return ApiError::TooManyRequests(retry_after).into_response();
    }

    // §5.3 allowlist: the file part's declared type must be acceptable
    // before the bytes are streamed. R2-B1: the classified kind's canonical
    // value is what gets recorded.
    let (declared, mime) = match resolve_declared(file.content_type().map(|m| m.as_ref())) {
        Ok(resolved) => resolved,
        Err(DeclaredRejection::Missing) => {
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ctx,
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
                ctx,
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

    // §2.3 A7 quota reservation: the multipart form declares no size, so
    // the per-object cap is the honest upper bound — leased BEFORE any byte
    // streams, settled (down to the real size) by the commit-time re-check
    // in record_upload. The doc_id is minted here (not at the manifest row)
    // so the lease names the document it guards. Every reject below
    // releases the lease best-effort: an answered rejection must not hold
    // its TTL.
    let doc_id = ulid::Ulid::generate().to_string();
    match state
        .store
        .reserve_quota(
            &credential.app_id,
            &doc_id,
            i64::try_from(cap).unwrap_or(i64::MAX),
            util::unix_now(),
        )
        .await
    {
        Ok(
            crate::manifest::ReserveOutcome::Reserved | crate::manifest::ReserveOutcome::Unlimited,
        ) => {}
        Ok(
            crate::manifest::ReserveOutcome::BytesExceeded { .. }
            | crate::manifest::ReserveOutcome::ObjectsExceeded { .. },
        ) => {
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ctx,
                "quota_exceeded",
            )
            .await;
            return ApiError::PayloadTooLarge("quota exceeded").into_response();
        }
        // AppUnknown: corrupt state, fail closed like the cap pre-check.
        // Err: the reserve transaction itself failed — an upload that cannot
        // lease quota must not stream (fail closed, §2.3).
        other => {
            if let Err(e) = other {
                tracing::error!(error = %e, "quota reserve failed");
            } else {
                tracing::error!(app_id = %credential.app_id, "credential row missing at reserve");
            }
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ctx,
                "reserve_failed",
            )
            .await;
            return ApiError::Unavailable("service temporarily unavailable").into_response();
        }
    }

    // Stream the file part into the object store: cap enforced per chunk
    // (§5.3 "again while streaming"), sha256 computed on the way, no full
    // buffering (§2.4); the head is collected for the sniff. Every reject
    // below releases the §2.3 lease first (best-effort — the GC reaps it
    // anyway within the TTL).
    let mut writer = match state.objects.writer(cap).await {
        Ok(writer) => writer,
        Err(e) => {
            let _ = state.store.release_reservation(&doc_id).await;
            return ApiError::from(e).into_response();
        }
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
                            let _ = state.store.release_reservation(&doc_id).await;
                            upload_reject_row(
                                state,
                                &credential.app_id,
                                Some(&subject_tag),
                                ctx,
                                "too_large",
                            )
                            .await;
                            return ApiError::PayloadTooLarge("size exceeds the upload cap")
                                .into_response();
                        }
                        other => {
                            let _ = state.store.release_reservation(&doc_id).await;
                            ApiError::from(other).into_response()
                        }
                    };
                }
            }
            Ok(None) => break,
            Err(e) => {
                // The whole-request ceiling (R5-A1) can fire here only for
                // an abusive metadata region — an honest file cap fires at
                // the writer first. A size event is 413 + its §5.5 row; a
                // transport fault stays a bare 400 (the byte path's rule).
                let _ = state.store.release_reservation(&doc_id).await;
                if matches!(e, multer::Error::StreamSizeExceeded { .. }) {
                    upload_reject_row(
                        state,
                        &credential.app_id,
                        Some(&subject_tag),
                        ctx,
                        "too_large",
                    )
                    .await;
                    return ApiError::PayloadTooLarge("size exceeds the upload cap")
                        .into_response();
                }
                tracing::warn!("multipart file part error mid-upload");
                return ApiError::BadRequest("upload body was unreadable".into()).into_response();
            }
        }
    }

    // §5.3: magic-byte sniff vs declared mime — mismatch → reject (415),
    // never override. Checked before publish so nothing lands in the object
    // store for a rejected upload.
    if content_mismatches(declared, &head) {
        let _ = state.store.release_reservation(&doc_id).await;
        upload_reject_row(
            state,
            &credential.app_id,
            Some(&subject_tag),
            ctx,
            "content_mismatch",
        )
        .await;
        return ApiError::UnsupportedMediaType("content does not match the declared type")
            .into_response();
    }

    let stored = match writer.finish().await {
        Ok(stored) => stored,
        Err(ObjectError::Empty) => {
            let _ = state.store.release_reservation(&doc_id).await;
            upload_reject_row(
                state,
                &credential.app_id,
                Some(&subject_tag),
                ctx,
                "empty_body",
            )
            .await;
            return ApiError::BadRequest("upload body is empty".into()).into_response();
        }
        Err(e) => {
            let _ = state.store.release_reservation(&doc_id).await;
            return ApiError::from(e).into_response();
        }
    };

    // §6 upload descriptor `sha256?`: the computed digest must match the
    // app-declared one.
    if digest_mismatches(declared_sha.as_deref(), &stored.sha256) {
        let _ = state.store.release_reservation(&doc_id).await;
        upload_reject_row(
            state,
            &credential.app_id,
            Some(&subject_tag),
            ctx,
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
    // The record_upload transaction settles the §2.3 lease on success; a
    // failure rolls it back — every arm below releases it.
    let created_at = util::unix_now();
    let new_doc = NewDocument {
        id: &doc_id,
        app_id: &credential.app_id,
        collection: collection.as_deref(),
        owner_subject: &subject,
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
        ip: ctx.ip.as_deref(),
        request_id: ctx.request_id.as_deref(),
        result: "ok",
        detail: None,
    };
    if let Err(e) = state.store.record_upload(new_doc, audit_entry).await {
        return match e {
            StoreError::DuplicateDocument => {
                let _ = state.store.release_reservation(&doc_id).await;
                upload_reject_row(
                    state,
                    &credential.app_id,
                    Some(&subject_tag),
                    ctx,
                    "conflict",
                )
                .await;
                ApiError::Conflict("document already exists").into_response()
            }
            // §2.3: the commit-time quota re-check failed — the bytes stay an
            // orphan object until GC (§3.3); the answer is the uniform 413.
            StoreError::QuotaExceeded => {
                let _ = state.store.release_reservation(&doc_id).await;
                upload_reject_row(
                    state,
                    &credential.app_id,
                    Some(&subject_tag),
                    ctx,
                    "quota_exceeded",
                )
                .await;
                ApiError::PayloadTooLarge("quota exceeded").into_response()
            }
            StoreError::AppUnknown => {
                let _ = state.store.release_reservation(&doc_id).await;
                upload_reject_row(
                    state,
                    &credential.app_id,
                    Some(&subject_tag),
                    ctx,
                    "app_unknown",
                )
                .await;
                ApiError::Unavailable("service temporarily unavailable").into_response()
            }
            other => {
                let _ = state.store.release_reservation(&doc_id).await;
                tracing::error!(error = %other, "upload manifest write failed");
                ApiError::from(other).into_response()
            }
        };
    }

    // §7.5: the multipart upload moved its body in — counted where the
    // exact size is known (the stored object), never from a Content-Length
    // claim.
    state.metrics.bytes_in(stored.size);
    state.metrics.upload_ok();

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

/// Metadata accumulated from the multipart fields before the `file` part
/// (the upload contract pins metadata BEFORE the file part). Each field is
/// the last value seen; unknown fields are drained and ignored.
struct UploadMetadata {
    subject: Option<String>,
    collection: Option<String>,
    declared_sha: Option<String>,
}

/// Maps a multipart parse/stream failure onto its typed response + §5.5
/// reject row (R5-A1): the whole-request byte ceiling answers the same 413
/// as every other over-cap upload; every other parse fault is a bare 400.
async fn multipart_reject(
    state: &AppState,
    app_id: &str,
    subject_tag: Option<&str>,
    ctx: &RequestCtx,
    error: &multer::Error,
) -> Response {
    if matches!(error, multer::Error::StreamSizeExceeded { .. }) {
        upload_reject_row(state, app_id, subject_tag, ctx, "too_large").await;
        return ApiError::PayloadTooLarge("size exceeds the upload cap").into_response();
    }
    upload_reject_row(state, app_id, subject_tag, ctx, "bad_request").await;
    ApiError::BadRequest("malformed multipart body".into()).into_response()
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
    ctx: &RequestCtx,
    result: &'static str,
) {
    reject_row(
        state,
        ctx,
        Some(app_id),
        DocumentUploadAction::REJECT_ACTION,
        subject_tag,
        None,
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
    ctx: &RequestCtx,
    message: &'static str,
) -> Response {
    upload_reject_row(state, app_id, subject_tag, ctx, "bad_request").await;
    ApiError::BadRequest(message.into()).into_response()
}

/// Reads one multipart metadata field fully, bounded: `None` when the field
/// exceeds [`METADATA_FIELD_MAX`], is not UTF-8, or the body errors — all
/// client faults answered with the same 400. Unknown fields are drained
/// through this too so the parser stays consistent.
async fn read_bounded_text(field: multer::Field<'_>) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_and_slack_bounds_compose() {
        // The bounded metadata region can never reach the whole-request
        // slack: MAX_PARTS fields × METADATA_FIELD_MAX + generous framing
        // stays far under METADATA_SLACK, so the per-object cap is the only
        // bound an honest upload can hit (R5-A1).
        let metadata_region = MAX_PARTS as u64 * METADATA_FIELD_MAX as u64 + 64 * MAX_PARTS as u64;
        assert!(metadata_region < METADATA_SLACK);
    }
}
