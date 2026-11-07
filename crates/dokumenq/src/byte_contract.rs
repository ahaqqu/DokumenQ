//! The §2.6 browser transfer contract (DESIGN.md §6 "Signed-URL endpoints",
//! amendment 1): everything byte responses and the preflight share, split
//! out of [`crate::byte_endpoints`] (R2-B2 convention — one HTTP subdomain
//! per file) so the two handlers and the preflight cannot drift:
//!
//! - the hygiene set on every byte response;
//! - the CORS echo (matched origin, never `*`) + `Vary`/expose headers;
//! - the CORS preflight (answered BEFORE signature verification, per-IP
//!   bounded, no audit row, no `allow-credentials`);
//! - `Range` parsing (single → 206, unsatisfiable → 416, multi/malformed →
//!   the full 200, RFC 9110 §14.2) and the strong ETag (`"<sha256>"`) with
//!   `If-None-Match` → 304;
//! - the §2.6 download disposition with RFC 5987 `filename*` for non-ASCII
//!   names;
//! - [`resolve_byte_document`]: the ONE GET/HEAD document core — app-scoped
//!   live-only lookup → object presence/size sanity → fail-closed audit →
//!   CORS inputs → ETag/disposition — so the two handlers differ only in
//!   their response shape (the B1 extraction; the reject-row label drift
//!   this closes was already observed once).

use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::fs::File;

use crate::audit::{RequestCtx, audit};
use crate::byte_endpoints::{ByteIpLimit, byte_reject_audit};
use crate::error::{ApiError, uniform_not_found};
use crate::http::AppState;
use crate::manifest::DocumentMeta;
use crate::signing::{Disposition, UrlToken};
use crate::storage::ObjectError;
use crate::util;

// ---------------------------------------------------------------------------
// §2.6 browser transfer contract: CORS echo, hygiene headers, Range, ETag
// ---------------------------------------------------------------------------

/// The §2.6 hygiene set on every byte response (nosniff, no-referrer, CORP,
/// sandbox CSP, private no-store). `Range`-shaping headers are added by the
/// handlers.
const BYTE_HYGIENE: [(&str, &str); 5] = [
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-resource-policy", "cross-origin"),
    ("content-security-policy", "default-src 'none'; sandbox"),
    ("cache-control", "private, no-store"),
];

/// Applies the hygiene set (and the §2.6 CORS echo when the request carried
/// a matched Origin) onto a byte response. `allow_origins` is the verified
/// app's allowlist — the echo names the MATCHED entry, never `*` (§2.6).
pub(crate) fn apply_byte_headers(
    response: &mut Response,
    origin: Option<&str>,
    allowlist: &[String],
) {
    let headers = response.headers_mut();
    for (name, value) in BYTE_HYGIENE {
        if let Ok(value) = value.parse::<axum::http::HeaderValue>() {
            headers.insert(axum::http::HeaderName::from_static(name), value);
        }
    }
    let Some(origin) = origin else {
        return;
    };
    let Some(matched) = crate::cors::match_origin(origin, allowlist) else {
        return;
    };
    if let Ok(value) = matched.parse::<axum::http::HeaderValue>() {
        headers.insert(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    headers.append(
        axum::http::header::VARY,
        axum::http::HeaderValue::from_static("Origin"),
    );
    headers.insert(
        axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
        axum::http::HeaderValue::from_static(
            "content-disposition, content-length, etag, x-request-id",
        ),
    );
}

/// Resolves the CORS echo inputs for a verified byte request: the request's
/// Origin header and the signing app's allowlist (`None` = unknown app —
/// corrupt state, treated as an empty allowlist).
pub(crate) async fn cors_inputs(
    state: &AppState,
    headers: &HeaderMap,
    app_id: &str,
) -> (Option<String>, Vec<String>) {
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let allowlist = state
        .store
        .find_app_allowed_origins(app_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    (origin, allowlist)
}

/// The §2.6 CORS preflight: `OPTIONS /v1/o/{doc_id}` is answered BEFORE
/// signature verification (a preflight carries no signed method), bounded
/// by the per-IP bucket, and writes NO audit row. The allowlist is looked
/// up from the URL's `a=` app id — the request is unsigned, so nothing here
/// authorizes anything: a preflight that echoes a matched origin still
/// faces the signature gate on the actual request. No `Access-Control-
/// Allow-Credentials`: the signed URL IS the credential (§2.6).
pub(crate) async fn preflight(
    State(state): State<Arc<AppState>>,
    _limit: ByteIpLimit,
    Path(doc_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let _ = doc_id; // the preflight authorizes nothing; the id is never read
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers_mut = response.headers_mut();
    headers_mut.append(
        axum::http::header::VARY,
        axum::http::HeaderValue::from_static("Origin"),
    );
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    else {
        return response;
    };
    // The app id from the (unsigned) query — bounded through the same
    // canonical-field policy before it reaches a manifest lookup.
    let app_id = query
        .as_deref()
        .and_then(|q| {
            q.split('&').find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                (k == "a").then_some(v)
            })
        })
        .and_then(percent_decode_query)
        .and_then(|a| util::audit_bounded(&a).map(str::to_owned));
    let Some(app_id) = app_id else {
        return response;
    };
    let allowlist = state
        .store
        .find_app_allowed_origins(&app_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let Some(matched) = crate::cors::match_origin(origin, &allowlist) else {
        // No entry matched: no CORS headers → the browser blocks the actual
        // request. The preflight itself still answers 204 (§2.6 contract).
        return response;
    };
    let headers_mut = response.headers_mut();
    for (name, value) in [
        (axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, matched),
        (
            axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
            "GET, PUT, HEAD, OPTIONS",
        ),
        (
            axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
            "content-type, content-disposition",
        ),
        (
            axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS,
            "content-disposition, content-length, etag, x-request-id",
        ),
        (axum::http::header::ACCESS_CONTROL_MAX_AGE, "600"),
    ] {
        if let Ok(value) = value.parse::<axum::http::HeaderValue>() {
            headers_mut.insert(name, value);
        }
    }
    response
}

/// Percent-decodes a query value leniently (the preflight's `a=` is
/// unsigned; an undecodable value simply matches nothing).
pub(crate) fn percent_decode_query(value: &str) -> Option<String> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|c| c.into_owned())
}

/// One parsed single-byte-range (§2.6: "a single `Range` → 206"; multi-range
/// is answered with the full 200).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteRange {
    /// Inclusive (start, end) clamped to the object size.
    Single(u64, u64),
    /// Syntactically valid but outside the object → 416.
    Unsatisfiable,
    /// Malformed or multi-range → ignore the header, serve the full 200
    /// (RFC 9110 §14.2: an invalid Range is ignored, not an error).
    Ignore,
}

/// Parses a `Range` header against an object of `size` bytes (§2.6).
/// Supported: `bytes=start-end`, `bytes=start-`, `bytes=-suffix`. A comma
/// (multi-range) or any malformed shape is [`ByteRange::Ignore`].
pub(crate) fn parse_range(header: &str, size: u64) -> ByteRange {
    let header = header.trim();
    let Some(spec) = header.strip_prefix("bytes=") else {
        return ByteRange::Ignore;
    };
    // Multi-range: one range only, per §2.6 (the full 200 otherwise).
    if spec.contains(',') {
        return ByteRange::Ignore;
    }
    let spec = spec.trim();
    if let Some((start_raw, end_raw)) = spec.split_once('-') {
        let start_raw = start_raw.trim();
        let end_raw = end_raw.trim();
        if start_raw.is_empty() {
            // Suffix form: last N bytes.
            let Ok(n) = end_raw.parse::<u64>() else {
                return ByteRange::Ignore;
            };
            if n == 0 || size == 0 {
                return ByteRange::Unsatisfiable;
            }
            let start = size.saturating_sub(n);
            return ByteRange::Single(start, size - 1);
        }
        let Ok(start) = start_raw.parse::<u64>() else {
            return ByteRange::Ignore;
        };
        if start >= size {
            return ByteRange::Unsatisfiable;
        }
        let end = match end_raw.parse::<u64>() {
            Ok(end) if end >= start => end.min(size - 1),
            Ok(_) => return ByteRange::Ignore, // end < start: malformed
            Err(_) => size - 1,                // open form: bytes=start-
        };
        ByteRange::Single(start, end)
    } else {
        ByteRange::Ignore
    }
}

/// RFC 5987 `attr-char` (the unreserved alphabet inside `filename*=`): the
/// percent-encoding set for the §2.6 non-ASCII download contract.
const RFC5987_ATTR: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

/// The §2.6 download disposition: sanitized basename in the quoted-string
/// `filename=` for ASCII names; non-ASCII names add the RFC 5987
/// `filename*=UTF-8''…` form plus an ASCII fallback (the sanitized name
/// with non-ASCII characters dropped — sanitization already removed quotes
/// and control characters, so the fallback is header-safe; an
/// all-non-ASCII name falls back to the §5.3 default).
pub(crate) fn content_disposition_value(disposition: Disposition, filename: &str) -> String {
    let word = match disposition {
        Disposition::Inline => "inline",
        Disposition::Attachment => "attachment",
    };
    if filename.is_ascii() {
        return format!("{word}; filename=\"{filename}\"");
    }
    let fallback: String = filename.chars().filter(|c| c.is_ascii()).collect();
    let fallback = if fallback.is_empty() {
        util::FALLBACK_FILENAME
    } else {
        fallback.as_str()
    };
    let encoded = percent_encoding::percent_encode(filename.as_bytes(), RFC5987_ATTR);
    format!("{word}; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
}

/// Strong ETag (§2.6): the sha256 IS the identity — content addressing makes
/// the digest the version tag for free.
pub(crate) fn etag_value(sha256: &str) -> String {
    format!("\"{sha256}\"")
}

/// Evaluates `If-None-Match` against the object's ETag (§2.6: 304 on
/// match). Handles `*`, comma lists, and `W/` weak prefixes (compared
/// weakly — our tags are always strong, so a weak marker never matches a
/// different digest).
pub(crate) fn if_none_match_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|candidate| {
        let candidate = candidate.trim();
        if candidate == "*" {
            return true;
        }
        let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
        candidate == etag
    })
}

/// Everything GET and HEAD share after the signature gate: the app-scoped,
/// live-only lookup (§5.2/§2.3 — missing/foreign/deleted are one uniform
/// 404), object presence + size sanity (§3.1 corruption answers 500, never
/// 404), the §5.5 fail-closed audit row (the disclosure must not happen
/// unaudited), and the CORS/ETag/disposition inputs. HEAD consumes the file
/// as a metadata proof (`_`), GET streams it.
pub(crate) struct ByteDocument {
    pub(crate) doc: DocumentMeta,
    pub(crate) file: File,
    pub(crate) len: u64,
    pub(crate) origin: Option<String>,
    pub(crate) allowlist: Vec<String>,
    pub(crate) etag: String,
    pub(crate) disposition: String,
}

pub(crate) async fn resolve_byte_document(
    state: &AppState,
    token: &UrlToken,
    doc_id: &str,
    ctx: &RequestCtx,
    reject_action: &'static str,
    audit_action: &'static str,
    headers: &HeaderMap,
) -> Result<ByteDocument, Box<Response>> {
    // App-scoped, live-only lookup (§5.2, §2.3): missing, foreign, or
    // soft-deleted documents all map to the uniform response.
    let doc = match state.store.find_live_document(&token.app_id, doc_id).await {
        Ok(Some(doc)) => doc,
        Ok(None) => {
            byte_reject_audit(state, ctx, reject_action, doc_id, Some(token), "not_found").await;
            return Err(Box::new(uniform_not_found()));
        }
        Err(e) => return Err(Box::new(ApiError::from(e).into_response())),
    };

    // Object presence and size sanity before any bytes or audit rows: a
    // manifest row whose bytes vanished is a corruption signal (§3.1 free
    // integrity checks), not a 404.
    let (file, len) = match state.objects.open(&doc.sha256).await {
        Ok(found) => found,
        Err(ObjectError::Missing) => {
            tracing::error!(doc_id, sha256 = %doc.sha256, "object missing for live document");
            state.metrics.object_missing();
            byte_reject_audit(
                state,
                ctx,
                reject_action,
                doc_id,
                Some(token),
                "object_missing",
            )
            .await;
            return Err(Box::new(
                ApiError::Internal("object missing".into()).into_response(),
            ));
        }
        Err(e) => {
            tracing::error!(doc_id, error = %e, "object open failed");
            return Err(Box::new(ApiError::from(e).into_response()));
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
            state,
            ctx,
            reject_action,
            doc_id,
            Some(token),
            "object_corrupt",
        )
        .await;
        return Err(Box::new(
            ApiError::Internal("object corrupt".into()).into_response(),
        ));
    }

    // §5.5 fail-closed: the audit row must exist before bytes leave the node
    // (the same rule PR #6 A2 pinned for mints).
    if let Err(e) = audit(
        state,
        ctx,
        Some(&token.app_id),
        Some(&token.subject_tag),
        audit_action,
        Some(doc_id),
        "ok",
    )
    .await
    {
        tracing::warn!(error = %e, "byte audit write failed; failing closed (§5.5)");
        return Err(Box::new(
            ApiError::Unavailable("service temporarily unavailable").into_response(),
        ));
    }

    let (origin, allowlist) = cors_inputs(state, headers, &token.app_id).await;
    let etag = etag_value(&doc.sha256);
    let filename = util::sanitize_filename(&doc.filename);
    let disposition = content_disposition_value(token.disposition, &filename);
    Ok(ByteDocument {
        doc,
        file,
        len,
        origin,
        allowlist,
        etag,
        disposition,
    })
}
