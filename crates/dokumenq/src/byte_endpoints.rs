//! Signed-URL byte endpoints (DESIGN.md §6): `GET /v1/o/{doc_id}` streams
//! bytes, `PUT /v1/o/{doc_id}` receives bytes. Extracted from `http.rs`
//! (R2-B2) as its own HTTP subdomain: it shares nothing with the app-token
//! handlers beyond [`crate::http::AppState`] and carries its own response
//! vocabulary — the uniform R-A2 404 and typed 413/415/409.
//!
//! R-A2 by construction (R2-B3): the parse-and-verify gate is the
//! [`VerifiedByteToken`] extractor. Its rejection IS the uniform response —
//! there is exactly one place where a failed gate becomes a response, so a
//! handler taking the token cannot return anything else and cannot reach
//! the manifest before the signature verifies.
//!
//! Order on the surface (§5.7): the [`ByteIpLimit`] extractor runs first —
//! a per-IP-throttled request answers a typed 429 (Retry-After) with no
//! audit row (R2-A4) — then the signature gate, then (signed PUT only) the
//! per-subject upload bucket inside the handler.
//!
//! Non-routed shapes under `/v1/o` (wrong method, extra segments) fall to
//! the scoped fallbacks (R2-A3), which run through the same [`ByteIpLimit`]
//! gate (R4-A4): no unauthenticated shape on this surface is unlimited. The
//! response is the same uniform body once the gate passes; no audit rows
//! either way.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, RawQuery, Request, State,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method as HttpMethod, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::json;

use crate::audit::{RequestCtx, audit, audit_best_effort};
use crate::error::{ApiError, uniform_not_found};
use crate::http::AppState;
use crate::manifest::{AuditEntry, NewDocument, StoreError, SubjectKind};
use crate::rate_limit::gate_ip;
use crate::signing::{Disposition, Method, UrlToken, VerifyError};
use crate::storage::{ObjectError, SNIFF_HEAD_BYTES};
use crate::upload::{
    UploadCap, content_length_exceeds, content_mismatches, digest_mismatches, resolve_declared,
    resolve_upload_cap,
};
use crate::util;

/// The byte-path subtree: mounted at `/v1/o` by the §6 router. The default
/// axum body limit does not apply here — the size cap is per-app and
/// enforced by streaming (§5.3, §2.3). Scoped fallbacks cover every
/// non-routed shape (wrong method, extra segments) with the uniform 404
/// (R2-A3), so no `/v1/o/…` shape leaks whether a route or document exists;
/// the fallbacks run through the same per-IP gate (R4-A4).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/{doc_id}",
            get(get_object)
                .put(put_object)
                .fallback(gated_fallback)
                .layer(DefaultBodyLimit::disable()),
        )
        .route("/", any(gated_fallback))
        .fallback(gated_fallback)
}

/// §5.7 per-IP byte-endpoint gate as an extractor (the R2-B3 shape): it
/// runs before [`VerifiedByteToken`], so a throttled request answers the
/// typed 429 with Retry-After and never reaches the signature gate, the
/// manifest, or the audit log (R2-A4: the reject-audit growth window this
/// slice closes). The check is ConnectInfo-keyed — per-IP, per §5.7 — and
/// its 429/no-audit policy is the shared [`crate::rate_limit::gate_ip`]
/// helper (R4-B1).
pub(crate) struct ByteIpLimit;

impl FromRequestParts<Arc<AppState>> for ByteIpLimit {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        gate_ip(parts, state, crate::rate_limit::Surface::Bytes)
            .await
            .map_err(|rejection| *rejection)?;
        Ok(Self)
    }
}

/// R4-A4: the `/v1/o` scoped fallbacks run through the same per-IP gate as
/// the routed handlers — no unauthenticated shape on the surface is
/// unlimited — then answer the uniform 404 (R2-A3). No audit rows either
/// way (R2-A4 holds).
pub(crate) async fn gated_fallback(_limit: ByteIpLimit) -> Response {
    uniform_not_found()
}

/// The verified byte request, produced by the R-A2 gate (R2-B3). Carries
/// what the handlers need beyond the state: the verified token, the
/// (percent-decoded) doc_id, and the peer IP for audit rows.
///
/// R-A2 (issue #5): every byte-endpoint gate rejection — malformed,
/// tampered, expired, method-mismatched signatures, and
/// unknown/foreign/deleted documents — maps to ONE identical response
/// ([`crate::error::uniform_not_found`]), so the endpoint is never a
/// doc-existence oracle (§2.3: a foreign app's object is indistinguishable
/// from a missing one; §5.2: fail closed). The distinguishing result labels
/// go to the audit log only (§5.5).
pub(crate) struct VerifiedByteToken {
    pub(crate) token: UrlToken,
    pub(crate) doc_id: String,
    pub(crate) ctx: RequestCtx,
}

impl FromRequestParts<Arc<AppState>> for VerifiedByteToken {
    /// The uniform 404 — the only rejection a failed gate can produce.
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Response> {
        // Route shape inputs first; their failures are fail-closed to the
        // same uniform response (a rejection here reveals nothing either).
        let doc_id = match Path::<String>::from_request_parts(parts, state).await {
            Ok(Path(doc_id)) => doc_id,
            Err(_) => return Err(uniform_not_found()),
        };
        // RawQuery cannot fail (Infallible rejection).
        let query = match RawQuery::from_request_parts(parts, state).await {
            Ok(RawQuery(query)) => query,
            Err(infallible) => match infallible {},
        };
        let ConnectInfo(addr) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| uniform_not_found())?;
        let mut ctx = RequestCtx::from_parts(parts);
        ctx.ip = Some(addr.ip().to_string());

        let expected = match parts.method {
            HttpMethod::GET => Method::Get,
            HttpMethod::PUT => Method::Put,
            // Routing only admits GET/PUT; anything else fails closed.
            _ => return Err(uniform_not_found()),
        };
        byte_gate(
            state,
            &ctx,
            reject_action(expected),
            expected,
            &doc_id,
            query.as_deref(),
        )
        .await
        .map(|token| Self { token, doc_id, ctx })
        .map_err(|()| uniform_not_found())
    }
}

/// Parse-and-verify gate (§5.2 fail-closed order: malformed → signature →
/// expiry → method). On any failure: an audited best-effort row, then
/// `Err(())` — the uniform response is materialized in exactly one place,
/// the [`VerifiedByteToken`] rejection.
async fn byte_gate(
    state: &AppState,
    ctx: &RequestCtx,
    reject_action: &'static str,
    expected: Method,
    doc_id: &str,
    query: Option<&str>,
) -> Result<UrlToken, ()> {
    let token = match UrlToken::parse(doc_id, query.unwrap_or("")) {
        Ok(token) => token,
        Err(_) => {
            byte_reject_audit(state, ctx, reject_action, doc_id, None, "malformed").await;
            return Err(());
        }
    };
    if let Err(e) = state.signer.verify(&token, expected, util::unix_now()) {
        let result = match e {
            VerifyError::BadSignature => "bad_signature",
            VerifyError::Expired => "expired",
            VerifyError::MethodMismatch => "method_mismatch",
            VerifyError::Malformed => "malformed",
        };
        byte_reject_audit(state, ctx, reject_action, doc_id, Some(&token), result).await;
        return Err(());
    }
    Ok(token)
}

fn reject_action(method: Method) -> &'static str {
    match method {
        Method::Get => "object.get.reject",
        Method::Put => "object.put.reject",
    }
}

/// Audit row for a byte-endpoint rejection (§5.5). Presented app_id /
/// subject_tag / doc_id are attacker-controlled there, so they pass through
/// [`util::audit_bounded`] — unfit values are simply omitted from the row,
/// the action/node/IP/result always remain.
async fn byte_reject_audit(
    state: &AppState,
    ctx: &RequestCtx,
    action: &'static str,
    doc_id: &str,
    token: Option<&UrlToken>,
    result: &'static str,
) {
    audit_best_effort(
        state,
        ctx,
        token
            .map(|t| t.app_id.as_str())
            .and_then(util::audit_bounded),
        token
            .map(|t| t.subject_tag.as_str())
            .and_then(util::audit_bounded),
        action,
        util::audit_bounded(doc_id),
        result,
    )
    .await;
}

/// `GET /v1/o/{doc_id}?m=get&e=…&a=…&u=…&d=…&mac=…` (§6): stream bytes.
/// Disposition honored (inline vs attachment); `Cache-Control: private,
/// no-store`; audited.
async fn get_object(
    State(state): State<Arc<AppState>>,
    _limit: ByteIpLimit,
    VerifiedByteToken { token, doc_id, ctx }: VerifiedByteToken,
) -> Response {
    // App-scoped, live-only lookup (§5.2, §2.3): missing, foreign, or
    // soft-deleted documents all map to the uniform response.
    let doc = match state.store.find_live_document(&token.app_id, &doc_id).await {
        Ok(Some(doc)) => doc,
        Ok(None) => {
            byte_reject_audit(
                &state,
                &ctx,
                "object.get.reject",
                &doc_id,
                Some(&token),
                "not_found",
            )
            .await;
            return uniform_not_found();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // Object presence and size sanity before any bytes or audit rows: a
    // manifest row whose bytes vanished is a corruption signal (§3.1 free
    // integrity checks), not a 404.
    let (file, len) = match state.objects.open(&doc.sha256).await {
        Ok(found) => found,
        Err(ObjectError::Missing) => {
            tracing::error!(doc_id, sha256 = %doc.sha256, "object missing for live document");
            byte_reject_audit(
                &state,
                &ctx,
                "object.get.reject",
                &doc_id,
                Some(&token),
                "object_missing",
            )
            .await;
            return ApiError::Internal("object missing".into()).into_response();
        }
        Err(e) => {
            tracing::error!(doc_id, error = %e, "object open failed");
            return ApiError::from(e).into_response();
        }
    };
    if len != doc.size.unsigned_abs() {
        tracing::error!(
            doc_id,
            manifest_size = doc.size,
            disk_size = len,
            "object size mismatch"
        );
        byte_reject_audit(
            &state,
            &ctx,
            "object.get.reject",
            &doc_id,
            Some(&token),
            "object_corrupt",
        )
        .await;
        return ApiError::Internal("object corrupt".into()).into_response();
    }

    // §5.5 fail-closed: the audit row must exist before bytes leave the node
    // (the same rule PR #6 A2 pinned for mints).
    if let Err(e) = audit(
        &state,
        &ctx,
        Some(&token.app_id),
        Some(&token.subject_tag),
        "object.get",
        Some(&doc_id),
        "ok",
    )
    .await
    {
        tracing::warn!(error = %e, "byte GET audit write failed; failing closed (§5.5)");
        return ApiError::Unavailable("service temporarily unavailable").into_response();
    }

    // Stream from disk — never fully buffered (§2.4). Disposition per the
    // signed `d` parameter (§6), always with a sanitized basename (§5.3).
    let filename = util::sanitize_filename(&doc.filename);
    let disposition = match token.disposition {
        Disposition::Inline => format!("inline; filename=\"{filename}\""),
        Disposition::Attachment => format!("attachment; filename=\"{filename}\""),
    };
    let stream = tokio_util::io::ReaderStream::new(file);
    (
        StatusCode::OK,
        [
            ("content-type", doc.mime.as_str()),
            ("content-length", len.to_string().as_str()),
            ("cache-control", "private, no-store"),
            ("content-disposition", disposition.as_str()),
            ("x-content-type-options", "nosniff"),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

/// `PUT /v1/o/{doc_id}?m=put&e=…&a=…&u=…&mac=…` (§6): receive bytes.
/// Size cap (Content-Length pre-check + while streaming) and magic-byte
/// sniff on completion; manifest row created; audited.
async fn put_object(
    State(state): State<Arc<AppState>>,
    _limit: ByteIpLimit,
    VerifiedByteToken { token, doc_id, ctx }: VerifiedByteToken,
    headers: HeaderMap,
    request: Request,
) -> Response {
    // §5.7: per-subject upload bucket (default 20/min, matching RumaQ's
    // vault). It runs right after the signature gate — the verified
    // subject_tag is the key — and before any manifest/object work. A
    // tripped bucket is a bare typed 429 with Retry-After and writes no
    // audit row (R2-A4).
    if let Err(retry_after) =
        state
            .limiter
            .check_upload_subject(&token.app_id, &token.subject_tag, util::unix_now())
    {
        return ApiError::TooManyRequests(retry_after).into_response();
    }

    // Replay guard: doc_ids are fresh ULIDs minted per authorize (§4.1), so
    // a live-or-deleted row for the id means a replayed URL (the predicate
    // mirrors the PK, R2-A1). Post-gate rejection — distinguishable only to
    // the (legitimate) URL holder. Advisory: the PK is authoritative (see
    // record_upload below), closing the concurrent interleaving this
    // pre-check cannot.
    match state.store.document_id_taken(&doc_id).await {
        Ok(true) => {
            byte_reject_audit(
                &state,
                &ctx,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "conflict",
            )
            .await;
            return ApiError::Conflict("document already exists").into_response();
        }
        Ok(false) => {}
        Err(e) => return ApiError::from(e).into_response(),
    }

    // Per-object upload cap re-checked at PUT completion (§2.3). The
    // aggregate max_bytes/max_objects quota lever is NOT enforced yet
    // (unreachable columns, PR #4 A7 — owed by the quota slice, R2-A5). The
    // credential row of the verified app provides the per-app override; a
    // vanished row is corrupt state → fail closed. Shared with the
    // app-token upload via [`crate::upload`].
    let cap = match resolve_upload_cap(&state, &token.app_id).await {
        Ok(UploadCap::Ok(cap)) => cap,
        Ok(UploadCap::AppUnknown) => {
            tracing::error!(app_id = %token.app_id, "credential row missing at PUT completion");
            byte_reject_audit(
                &state,
                &ctx,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "app_unknown",
            )
            .await;
            return ApiError::Unavailable("service temporarily unavailable").into_response();
        }
        Err(e) => return ApiError::from(e).into_response(),
    };

    // §2.4 amendment-1: the signed descriptor (z = size, t = mime) is
    // mandatory on the signed-PUT path — mint refuses to emit a PUT URL
    // without one, so a signature-valid URL lacking the descriptor is
    // malformed for this surface and fails closed (uniform 404).
    let (Some(declared_size), Some(signed_mime)) = (token.size, token.mime.as_deref()) else {
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "malformed",
        )
        .await;
        return uniform_not_found();
    };

    // §5.3: size cap enforced on Content-Length *before* reading the body —
    // the per-object cap first (413), then the signed descriptor (§2.6: a
    // body whose length differs from z is rejected, 415).
    if content_length_exceeds(&headers, cap) {
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "too_large",
        )
        .await;
        return ApiError::PayloadTooLarge("size exceeds the upload cap").into_response();
    }
    let declared_length = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared_length.is_some_and(|cl| cl != declared_size) {
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "size_mismatch",
        )
        .await;
        return ApiError::UnsupportedMediaType("content length does not match the signed size")
            .into_response();
    }

    // §5.3 allowlist, anchored on the SIGNED mime (authorize validated it;
    // re-classify here so the sniff references exactly what was minted).
    // A signed mime that no longer classifies is corrupt state — mint only
    // signs allowlisted values — and fails closed.
    let (declared, mime) = match resolve_declared(Some(signed_mime)) {
        Ok(resolved) => resolved,
        Err(_) => {
            tracing::error!(mime = %signed_mime, "signed mime failed classification");
            byte_reject_audit(
                &state,
                &ctx,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "unsupported_media_type",
            )
            .await;
            return ApiError::UnsupportedMediaType("unsupported media type").into_response();
        }
    };

    // Stream the body into the object store: cap enforced per chunk while
    // streaming (§5.3), sha256 computed on the way, no full buffering (§2.4).
    let mut body = request.into_body();
    let mut writer = match state.objects.writer(cap).await {
        Ok(writer) => writer,
        Err(e) => {
            tracing::error!(error = %e, "object writer creation failed");
            return ApiError::from(e).into_response();
        }
    };
    let mut head: Vec<u8> = Vec::new();
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                let Some(data) = frame.data_ref() else {
                    continue;
                };
                if head.len() < SNIFF_HEAD_BYTES {
                    let take = (SNIFF_HEAD_BYTES - head.len()).min(data.len());
                    head.extend_from_slice(&data[..take]);
                }
                if let Err(e) = writer.write(data).await {
                    return match e {
                        ObjectError::TooLarge => {
                            byte_reject_audit(
                                &state,
                                &ctx,
                                "object.put.reject",
                                &doc_id,
                                Some(&token),
                                "too_large",
                            )
                            .await;
                            ApiError::PayloadTooLarge("size exceeds the upload cap").into_response()
                        }
                        other => {
                            tracing::error!(error = %other, "object write failed");
                            ApiError::from(other).into_response()
                        }
                    };
                }
            }
            Some(Err(e)) => {
                tracing::warn!(error = %e, "request body error mid-upload");
                return ApiError::BadRequest("upload body was unreadable".into()).into_response();
            }
            None => break,
        }
    }

    // §5.3: magic-byte sniff vs the SIGNED mime — mismatch → reject (415),
    // never override. Checked before publish so nothing is written to the
    // object store for a rejected upload.
    if content_mismatches(declared, &head) {
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "content_mismatch",
        )
        .await;
        return ApiError::UnsupportedMediaType("content does not match the declared type")
            .into_response();
    }

    let stored = match writer.finish().await {
        Ok(stored) => stored,
        Err(ObjectError::Empty) => {
            byte_reject_audit(
                &state,
                &ctx,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "empty_body",
            )
            .await;
            return ApiError::BadRequest("upload body is empty".into()).into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "object publish failed");
            return ApiError::from(e).into_response();
        }
    };

    // §2.6: the delivered body must match the signed length exactly — the
    // descriptor can no longer be widened by the browser (amendment 1).
    // The size check runs before publish-adjacent digest verification so
    // the descriptor failure (the §2.6 contract) is the answer, and nothing
    // manifested either way.
    if stored.size != declared_size {
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "size_mismatch",
        )
        .await;
        return ApiError::UnsupportedMediaType("content does not match the signed size")
            .into_response();
    }

    // §6 upload descriptor `sha256?`: verify the computed digest against
    // the app-declared one (carried in the signed `s=` parameter).
    if digest_mismatches(token.sha256.as_deref(), &stored.sha256) {
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "sha_mismatch",
        )
        .await;
        return ApiError::BadRequest("content does not match the declared digest".into())
            .into_response();
    }

    // §5.3: filenames stripped to sanitized basenames. The browser supplies
    // the name via Content-Disposition; RFC 5987 filename* is not parsed.
    let filename = headers
        .get(axum::http::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(content_disposition_filename)
        .map(|raw| util::sanitize_filename(&raw))
        .unwrap_or_else(|| util::FALLBACK_FILENAME.to_string());

    // Manifest row + object_refs + audit row commit atomically (§3.2, §5.5
    // fail-closed): an upload can never be manifested without its audit row.
    // The documents PK is the authoritative replay guard (R2-A1): a loser of
    // a concurrent same-URL race comes back as a typed duplicate, mapped to
    // the same conflict (409) the advisory pre-check reports — with its own
    // audit row, never a 500.
    let new_doc = NewDocument {
        id: &doc_id,
        app_id: &token.app_id,
        collection: token.collection.as_deref(),
        owner_subject: &token.subject_tag,
        owner_subject_kind: SubjectKind::SubjectTag,
        filename: &filename,
        mime: &mime,
        size: i64::try_from(stored.size).unwrap_or(i64::MAX),
        sha256: &stored.sha256,
        home_node: &state.config.node_id,
        created_at: util::unix_now(),
    };
    let audit_entry = AuditEntry {
        node: &state.config.node_id,
        app_id: Some(&token.app_id),
        subject_tag: Some(&token.subject_tag),
        action: "object.put",
        document_id: Some(&doc_id),
        ip: ctx.ip.as_deref(),
        request_id: ctx.request_id.as_deref(),
        result: "ok",
        detail: None,
    };
    if let Err(e) = state.store.record_upload(new_doc, audit_entry).await {
        return match e {
            StoreError::DuplicateDocument => {
                byte_reject_audit(
                    &state,
                    &ctx,
                    "object.put.reject",
                    &doc_id,
                    Some(&token),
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

    (
        StatusCode::CREATED,
        Json(json!({
            "doc_id": doc_id,
            "sha256": stored.sha256,
            "size": stored.size,
            "mime": mime,
        })),
    )
        .into_response()
}

/// Extracts `filename=` from a Content-Disposition header value (quoted or
/// bare). Value only — the disposition intent comes from the signed `d=`.
fn content_disposition_filename(value: &str) -> Option<String> {
    value.split(';').find_map(|part| {
        let part = part.trim();
        let rest = part.strip_prefix("filename=")?;
        Some(rest.trim().trim_matches('"').to_string())
    })
}
