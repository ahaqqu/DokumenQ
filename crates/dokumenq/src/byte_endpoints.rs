//! Signed-URL byte endpoints (DESIGN.md §6): `GET /v1/o/{doc_id}` streams
//! bytes, `HEAD` answers headers under a get signature, `PUT` receives
//! bytes, and `OPTIONS` answers the §2.6 CORS preflight. Extracted from
//! `http.rs` (R2-B2) as its own HTTP subdomain: it shares nothing with the
//! app-token handlers beyond [`crate::http::AppState`] and carries its own
//! response vocabulary — the uniform R-A2 404 and typed 413/415/409. The
//! PUT stays create-only (DESIGN.md §6: "never a silent overwrite"); its
//! `409 document_exists` carries the existing object's digest payload for
//! the row's OWN app (issue #23, OQ-3(i) — the reconcile answer a lost
//! response retries against), and the same bare envelope as before for a
//! foreign app (§2.3).
//!
//! Browser contract (§2.6, amendment 1): `Accept-Ranges: bytes` with a
//! single `Range` → `206` + `Content-Range` (multi-range → the full 200),
//! unsatisfiable → `416` + `Content-Range: bytes */<size>`; a strong
//! `ETag: "<sha256>"` with `If-None-Match` → `304` (content addressing
//! makes the digest the identity); preflight is answered BEFORE signature
//! verification (a preflight carries no signed method), bounded by the
//! per-IP bucket, and writes no audit row. Every byte response carries the
//! §2.6 hygiene set: `X-Content-Type-Options: nosniff`,
//! `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy:
//! cross-origin`, `Content-Security-Policy: default-src 'none'; sandbox`,
//! `Cache-Control: private, no-store`. CORS echo applies only when the
//! verified app's allowlist matches the request Origin (never `*`).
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
use axum::routing::any;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::json;

use crate::audit::{RequestCtx, audit_best_effort};
use crate::byte_contract::{
    ByteDocument, ByteRange, apply_byte_headers, cors_inputs, if_none_match_matches, parse_range,
    preflight, resolve_byte_document,
};
use crate::error::{ApiError, DocumentExists, document_exists_response, uniform_not_found};
use crate::http::AppState;
use crate::manifest::{AuditEntry, DocumentRecord, NewDocument, StoreError, SubjectKind};
use crate::rate_limit::gate_ip;
use crate::signing::{Method, UrlToken, VerifyError};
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
            // The `any()` marker (R6-A4/D1-A1): MethodRouter::fallback
            // responses would otherwise be stamped with the routed methods'
            // `Allow` header — a wrong-method probe would answer the uniform
            // 404 WITH `allow: GET,HEAD,PUT,OPTIONS` and prove the route
            // exists in header form (the D1-A1 trap the internal routes
            // were pinned against; §1.3 byte-identity holds only without
            // the stamp).
            any(gated_fallback)
                .get(get_object)
                .head(head_object)
                .put(put_object)
                .options(preflight)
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
        // The audit address is the §2.5.1 resolution the ByteIpLimit gate
        // parked in the extensions (the limiter keyed on the same value);
        // RequestCtx::from_parts reads it back — the TCP peer is the
        // fallback. No recompute-and-overwrite here: the extension is the
        // resolution's one channel. The ConnectInfo extraction stays as a
        // fail-closed precondition (a request without a peer address answers
        // the uniform 404), not an input to the audit address.
        let ConnectInfo(_) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .map_err(|_| uniform_not_found())?;
        let ctx = RequestCtx::from_parts(parts);

        let expected = match parts.method {
            // §2.6: HEAD answers under a GET signature — the same method
            // scope, headers only.
            HttpMethod::GET | HttpMethod::HEAD => Method::Get,
            HttpMethod::PUT => Method::Put,
            // Routing only admits GET/HEAD/PUT; anything else fails closed.
            _ => return Err(uniform_not_found()),
        };
        let token = byte_gate(
            state,
            &ctx,
            reject_action(expected),
            expected,
            &doc_id,
            query.as_deref(),
        )
        .await
        .map_err(|()| uniform_not_found())?;

        // §5.4 (amendment 1 #4): the at-rest gate is a runtime posture, not
        // a one-shot registration check — identity-class byte operations
        // answer 503 whenever the vps-written attestation is absent, so an
        // app cannot keep serving identity bytes after the file disappears
        // (or was never provisioned on this node). The distinguishing
        // result goes to the audit row; the body names the §5.4 cause.
        let data_class = match state.store.find_app_data_class(&token.app_id).await {
            Ok(dc) => dc,
            Err(e) => return Err(ApiError::from(e).into_response()),
        };
        // A credential-less app_id is treated as NOT identity: the §5.4 gate
        // must not become a credential-state oracle (a 503 here would
        // distinguish "unknown app" from "missing document" — the uniform
        // 404 below already answers that case, §2.3). Upload paths keep
        // their own fail-closed pre-checks (resolve_upload_cap).
        if data_class.as_deref() == Some("identity") && !state.config.at_rest_attested() {
            byte_reject_audit(
                state,
                &ctx,
                reject_action(expected),
                &doc_id,
                Some(&token),
                "at_rest_unattested",
            )
            .await;
            return Err(ApiError::Unavailable(
                "data_class=identity requires the §5.4 at-rest attestation on this host",
            )
            .into_response());
        }

        Ok(Self { token, doc_id, ctx })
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
/// the action/node/IP/result always remain. Signed-PUT rejections double as
/// the §7.5 upload-reject counters (reason labels in the fixed
/// [`crate::metrics::Metrics`] set; unknown labels fold into `other`).
pub(crate) async fn byte_reject_audit(
    state: &AppState,
    ctx: &RequestCtx,
    action: &'static str,
    doc_id: &str,
    token: Option<&UrlToken>,
    result: &'static str,
) {
    if action == "object.put.reject" {
        state.metrics.upload_rejected(result);
    }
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

/// `GET /v1/o/{doc_id}?…` (§6, §2.6): stream bytes. The lookup, sanity,
/// audit, and CORS/ETag/disposition inputs are the shared
/// [`resolve_byte_document`] core; only the response shape lives here —
/// `If-None-Match` → 304, single Range → 206, unsatisfiable → 416,
/// multi/malformed → the full 200 (RFC 9110 §14.2).
async fn get_object(
    State(state): State<Arc<AppState>>,
    _limit: ByteIpLimit,
    VerifiedByteToken { token, doc_id, ctx }: VerifiedByteToken,
    headers: HeaderMap,
) -> Response {
    let ByteDocument {
        doc,
        mut file,
        len,
        origin,
        allowlist,
        etag,
        disposition,
    } = match resolve_byte_document(
        &state,
        &token,
        &doc_id,
        &ctx,
        "object.get.reject",
        "object.get",
        &headers,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(response) => return *response,
    };

    // §2.6: If-None-Match is evaluated before Range — a match is a 304 with
    // the metadata set and no body.
    if let Some(inm) = headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && if_none_match_matches(inm, &etag)
    {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        response
            .headers_mut()
            .insert(axum::http::header::ETAG, etag.parse().unwrap());
        apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
        return response;
    }

    // §2.6: single Range → 206 + Content-Range; unsatisfiable → 416 +
    // `Content-Range: bytes */<size>`; malformed or multi-range → the full
    // 200 (RFC 9110 §14.2).
    let range = headers
        .get(axum::http::header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|header| parse_range(header, len))
        .unwrap_or(ByteRange::Ignore);

    match range {
        ByteRange::Single(start, end) => {
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            let slice_len = end - start + 1;
            if let Err(e) = file.seek(std::io::SeekFrom::Start(start)).await {
                tracing::error!(doc_id, error = %e, "range seek failed");
                return ApiError::Internal("internal error".into()).into_response();
            }
            state.metrics.bytes_out(slice_len);
            let stream = tokio_util::io::ReaderStream::new(file.take(slice_len));
            let mut response = (
                StatusCode::PARTIAL_CONTENT,
                [
                    ("content-type", doc.mime.as_str()),
                    ("content-length", slice_len.to_string().as_str()),
                    (
                        "content-range",
                        format!("bytes {start}-{end}/{len}").as_str(),
                    ),
                    ("accept-ranges", "bytes"),
                    ("etag", etag.as_str()),
                    ("content-disposition", disposition.as_str()),
                ],
                Body::from_stream(stream),
            )
                .into_response();
            apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
            response
        }
        ByteRange::Unsatisfiable => {
            let mut response = (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [
                    ("content-range", format!("bytes */{len}").as_str()),
                    ("accept-ranges", "bytes"),
                    ("etag", etag.as_str()),
                ],
            )
                .into_response();
            apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
            response
        }
        ByteRange::Ignore => {
            // Stream from disk — never fully buffered (§2.4).
            state.metrics.bytes_out(len);
            let stream = tokio_util::io::ReaderStream::new(file);
            let mut response = (
                StatusCode::OK,
                [
                    ("content-type", doc.mime.as_str()),
                    ("content-length", len.to_string().as_str()),
                    ("accept-ranges", "bytes"),
                    ("etag", etag.as_str()),
                    ("content-disposition", disposition.as_str()),
                ],
                Body::from_stream(stream),
            )
                .into_response();
            apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
            response
        }
    }
}

/// `HEAD /v1/o/{doc_id}?…` (§6): headers only, under a get signature — the
/// same [`resolve_byte_document`] core as GET (identical gate, sanity,
/// fail-closed audit as `object.head`, ETag/`If-None-Match`, CORS echo),
/// with only the response shape differing: no body, never streamed.
async fn head_object(
    State(state): State<Arc<AppState>>,
    _limit: ByteIpLimit,
    VerifiedByteToken { token, doc_id, ctx }: VerifiedByteToken,
    headers: HeaderMap,
) -> Response {
    let ByteDocument {
        doc,
        file: _,
        len,
        origin,
        allowlist,
        etag,
        disposition,
    } = match resolve_byte_document(
        &state,
        &token,
        &doc_id,
        &ctx,
        "object.head.reject",
        "object.head",
        &headers,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(response) => return *response,
    };

    // §2.6: HEAD answers the same conditional GET semantics.
    if let Some(inm) = headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && if_none_match_matches(inm, &etag)
    {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        response
            .headers_mut()
            .insert(axum::http::header::ETAG, etag.parse().unwrap());
        apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
        return response;
    }

    let mut response = (
        StatusCode::OK,
        [
            ("content-type", doc.mime.as_str()),
            ("content-length", len.to_string().as_str()),
            ("accept-ranges", "bytes"),
            ("etag", etag.as_str()),
            ("content-disposition", disposition.as_str()),
        ],
    )
        .into_response();
    apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
    response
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

    // §7.3/§7.5: above the disk watermark the upload is refused before any
    // manifest/object work — a full disk is a clean 503 with its audit row,
    // not a half-written object and a 500 storm. The lease minted at
    // authorize is simply left to expire (GC reaps it, §3.2).
    if state.disk.exceeded() {
        let _ = state.store.release_reservation(&doc_id).await;
        byte_reject_audit(
            &state,
            &ctx,
            "object.put.reject",
            &doc_id,
            Some(&token),
            "disk_over_watermark",
        )
        .await;
        return ApiError::Unavailable("service temporarily unavailable").into_response();
    }

    // §2.6 CORS echo inputs, resolved once for the two responses a browser
    // client must be able to READ cross-origin (M1X-A1, review of #24): the
    // reconcile `409` — this PR's deliverable, the answer a lost-response
    // retry compares digests against — and the `201` (the §6 digest
    // verification). Without the matched-origin echo a `mode: 'cors'` fetch
    // (OFFLINE-SYNC.md §2.1) rejects with TypeError and §5.3 would
    // misclassify the reconcile answer as retryable(network). The other
    // PUT rejections stay bare, matching the GET/HEAD reject convention
    // (their gated 404s carry no echo either).
    let (origin, allowlist) = cors_inputs(&state, &headers, &token.app_id).await;

    // Replay guard: a live-or-deleted row for the id means a replayed URL
    // or a client-bound key that already committed (§4.1 / issue #23
    // OQ-3(i); the predicate mirrors the PK, R2-A1). Post-gate rejection —
    // distinguishable only to the (legitimate) URL holder. Advisory: the PK
    // is authoritative (see record_upload below), closing the concurrent
    // interleaving this pre-check cannot. The 409 carries the existing
    // object's digest payload for the row's OWN app (§3.3 step 5) so the
    // retrying client can reconcile; a foreign app's replay answers the
    // same bare conflict as before (§2.3). The row resolved here feeds the
    // response directly (M1X-B2, review of #24) — no second PK fetch.
    match state.store.find_document_any_state(&doc_id).await {
        Ok(Some(existing)) => {
            let _ = state.store.release_reservation(&doc_id).await;
            byte_reject_audit(
                &state,
                &ctx,
                "object.put.reject",
                &doc_id,
                Some(&token),
                "conflict",
            )
            .await;
            return document_exists_conflict(&token, &doc_id, Some(existing), &origin, &allowlist);
        }
        Ok(None) => {}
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
            let _ = state.store.release_reservation(&doc_id).await;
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
        let _ = state.store.release_reservation(&doc_id).await;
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
        let _ = state.store.release_reservation(&doc_id).await;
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
        let _ = state.store.release_reservation(&doc_id).await;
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
            let _ = state.store.release_reservation(&doc_id).await;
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
            let _ = state.store.release_reservation(&doc_id).await;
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
                            let _ = state.store.release_reservation(&doc_id).await;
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
                            let _ = state.store.release_reservation(&doc_id).await;
                            tracing::error!(error = %other, "object write failed");
                            ApiError::from(other).into_response()
                        }
                    };
                }
            }
            Some(Err(e)) => {
                let _ = state.store.release_reservation(&doc_id).await;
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
        let _ = state.store.release_reservation(&doc_id).await;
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
            let _ = state.store.release_reservation(&doc_id).await;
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
        let _ = state.store.release_reservation(&doc_id).await;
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
        let _ = state.store.release_reservation(&doc_id).await;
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
                let _ = state.store.release_reservation(&doc_id).await;
                byte_reject_audit(
                    &state,
                    &ctx,
                    "object.put.reject",
                    &doc_id,
                    Some(&token),
                    "conflict",
                )
                .await;
                // Same conflict the advisory pre-check reports (R2-A1) —
                // including the OQ-3(i) digest payload (issue #23): the
                // winner's row is exactly the "existing object" a losing
                // retry reconciles against. This site has no row in hand
                // (the loser never saw one), so it fetches its own — the
                // 409 outcome is already fixed, so a lookup fault degrades
                // to the bare envelope (never a 500 masking the conflict).
                let existing = match state.store.find_document_any_state(&doc_id).await {
                    Ok(row) => row,
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            "conflict payload lookup failed; answering bare 409"
                        );
                        None
                    }
                };
                document_exists_conflict(&token, &doc_id, existing, &origin, &allowlist)
            }
            // §2.3 A7: the commit-time quota re-check failed — the streamed
            // bytes stay an orphan object until GC reclaims them (§3.3); the
            // answer is the uniform 413 with its reject row. The record_upload
            // rollback also rolled back the lease settle; the lease itself
            // stays released-by-GC (expired rows are reaped), and a live
            // re-serve of the URL is a typed 409 via the advisory pre-check.
            StoreError::QuotaExceeded => {
                let _ = state.store.release_reservation(&doc_id).await;
                byte_reject_audit(
                    &state,
                    &ctx,
                    "object.put.reject",
                    &doc_id,
                    Some(&token),
                    "quota_exceeded",
                )
                .await;
                ApiError::PayloadTooLarge("quota exceeded").into_response()
            }
            StoreError::AppUnknown => {
                let _ = state.store.release_reservation(&doc_id).await;
                byte_reject_audit(
                    &state,
                    &ctx,
                    "object.put.reject",
                    &doc_id,
                    Some(&token),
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

    // §7.5: the signed PUT moved its body in — counted where the exact size
    // is known (the stored object), never from a Content-Length claim.
    state.metrics.bytes_in(stored.size);
    state.metrics.upload_ok();

    // The 201 carries the §2.6 echo like its GET/HEAD siblings (M1X-A1):
    // the browser's §6 digest verification reads the body cross-origin.
    let mut response = (
        StatusCode::CREATED,
        Json(json!({
            "doc_id": doc_id,
            "sha256": stored.sha256,
            "size": stored.size,
            "mime": mime,
        })),
    )
        .into_response();
    apply_byte_headers(&mut response, origin.as_deref(), &allowlist);
    response
}

/// The §3.3 step-5 replay conflict with the OQ-3(i) digest payload (issue
/// #23): the existing row's `{doc_id, size, sha256, mime}` — the caller's
/// already-resolved `documents` row (DESIGN.md §3.2, the authoritative
/// manifest row; M1X-B2 — never a second PK fetch for a row in hand) — is
/// disclosed only when the row belongs to the SIGNING app; a foreign
/// replay answers the same bare envelope as before (§2.3: no cross-app
/// content disclosure; the app-scoping is by construction here). The
/// response carries the §2.6 CORS echo (M1X-A1): the reconcile answer must
/// be readable by the cross-origin client it is built for.
fn document_exists_conflict(
    token: &UrlToken,
    doc_id: &str,
    existing: Option<DocumentRecord>,
    origin: &Option<String>,
    allowlist: &[String],
) -> Response {
    let existing = existing
        .filter(|row| row.app_id == token.app_id)
        .map(|row| DocumentExists {
            doc_id: doc_id.to_string(),
            size: row.size,
            sha256: row.sha256,
            mime: row.mime,
        });
    let mut response = document_exists_response(existing);
    apply_byte_headers(&mut response, origin.as_deref(), allowlist);
    response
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
