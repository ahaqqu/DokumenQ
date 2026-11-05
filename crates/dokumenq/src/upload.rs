//! Shared upload hardening (DESIGN.md §5.3, §2.3, §6): the single copy of
//! the rules consumed by BOTH upload surfaces — the signed-URL byte path
//! ([`crate::byte_endpoints`] `PUT /v1/o/{doc_id}`) and the app-token
//! multipart upload ([`crate::documents`] `PUT /v1/documents`) — so the two
//! surfaces cannot drift:
//!
//! - per-object cap resolution (§2.3: per-app `max_upload_bytes` override
//!   wins over the config default; a vanished credential row is corrupt
//!   state and fails closed);
//! - the Content-Length pre-check (§5.3: size cap enforced on
//!   Content-Length *before* reading the body);
//! - the declared-type allowlist and canonical mime (§5.3; R2-B1: the
//!   classified kind's canonical value is what gets recorded, aliases
//!   normalize);
//! - the magic-byte sniff gate (§5.3: mismatch → reject, never override);
//! - the declared-digest verification (§6 upload descriptor `sha256?`).
//!
//! Each check returns a typed outcome; the caller maps it onto its own
//! response vocabulary and §5.5 audit labels (the byte path audits
//! `object.put.reject`, the app-token surface `document.upload.reject`).
//! The streaming write loop itself is per-surface (raw body frames vs
//! multipart part chunks) but both feed the same
//! [`crate::storage::ObjectStore::writer`], whose per-chunk cap enforces
//! §5.3 "again while streaming".

use axum::http::HeaderMap;

use crate::http::AppState;
use crate::manifest::StoreError;
use crate::sniff::{self, Declared};

/// Per-object upload cap (§2.3): the credential override wins when positive,
/// else the config default. Shared by authorize, PUT completion on the byte
/// path, and the app-token upload (moved here from `http.rs` so the whole
/// upload policy lives in one module).
pub(crate) fn upload_cap(max_upload_bytes: &Option<i64>, config: &crate::config::Config) -> u64 {
    max_upload_bytes
        .and_then(|v| u64::try_from(v).ok())
        .filter(|v| *v > 0)
        .unwrap_or(config.max_upload_bytes_default)
}

/// Outcome of the per-object cap resolution for an upload (§2.3).
pub(crate) enum UploadCap {
    /// The cap in bytes (credential override or config default).
    Ok(u64),
    /// No credential row exists at all — corrupt state; callers fail closed
    /// (typed 503 + reject row), never upload against an unknown app.
    AppUnknown,
}

/// Resolves the per-object cap for `app_id` (§2.3 "enforced at
/// `/v1/authorize` and again at PUT completion" — the app-token upload has
/// no authorize step, so PUT completion is its only enforcement point).
pub(crate) async fn resolve_upload_cap(
    state: &AppState,
    app_id: &str,
) -> Result<UploadCap, StoreError> {
    match state.store.find_app_upload_cap(app_id).await? {
        crate::manifest::AppUploadCap::Row(max_upload_bytes) => {
            Ok(UploadCap::Ok(upload_cap(&max_upload_bytes, &state.config)))
        }
        crate::manifest::AppUploadCap::Missing => Ok(UploadCap::AppUnknown),
    }
}

/// §5.3 Content-Length pre-check: true when the request declares a length
/// over `cap`. Multipart requests declare the length of the whole request
/// (metadata + boundaries + file), so the pre-check is conservative there —
/// the exact file bound is the streaming cap on the writer.
pub(crate) fn content_length_exceeds(headers: &HeaderMap, cap: u64) -> bool {
    headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|declared| declared > cap)
}

/// The declared-type stage failure (§5.3). `Missing` = no declaration at all
/// (nothing to verify the bytes against); `Unsupported` = a declaration not
/// on the allowlist. Distinct errors keep the exact error types (R2-B4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeclaredRejection {
    Missing,
    Unsupported,
}

/// Resolves the declared media type against the §5.3 allowlist and produces
/// the mime to record (R2-B1: the classified kind's canonical value —
/// aliases like `image/jpg` normalize to `image/jpeg`; the passthrough keeps
/// its declared octet-stream). `content_type` of `None` means no declaration
/// was presented.
pub(crate) fn resolve_declared(
    content_type: Option<&str>,
) -> Result<(Declared, String), DeclaredRejection> {
    let content_type = content_type.ok_or(DeclaredRejection::Missing)?;
    if content_type.is_empty() {
        return Err(DeclaredRejection::Missing);
    }
    match sniff::classify_declared(content_type) {
        Ok(Declared::Sniff(kind)) => Ok((Declared::Sniff(kind), kind.mime().to_string())),
        Ok(Declared::Passthrough) => Ok((
            Declared::Passthrough,
            sniff::bare_mime(content_type).to_ascii_lowercase(),
        )),
        Err(_) => Err(DeclaredRejection::Unsupported),
    }
}

/// §5.3 magic-byte sniff gate: true when the head bytes do NOT match the
/// declared sniffable type — reject (415), never override. Passthrough
/// declarations have nothing to sniff.
pub(crate) fn content_mismatches(declared: Declared, head: &[u8]) -> bool {
    match declared {
        Declared::Sniff(kind) => !sniff::sniff_matches(kind, head),
        Declared::Passthrough => false,
    }
}

/// §6 upload descriptor `sha256?`: true when the app declared a digest and
/// the computed one differs. `declared` is the normalized 64-hex digest.
pub(crate) fn digest_mismatches(declared: Option<&str>, stored_sha256: &str) -> bool {
    declared.is_some_and(|declared| declared != stored_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[test]
    fn content_length_pre_check_bounds_the_declared_length() {
        let hs = headers(&[("content-length", "101")]);
        assert!(content_length_exceeds(&hs, 100), "over the cap");
        let hs = headers(&[("content-length", "100")]);
        assert!(
            !content_length_exceeds(&hs, 100),
            "exactly the cap is allowed"
        );
        // No Content-Length header at all: the pre-check cannot judge — the
        // streaming cap is the enforcement (§5.3 "again while streaming").
        assert!(!content_length_exceeds(&headers(&[]), 100));
        // A non-numeric declaration is not a length claim.
        let hs = headers(&[("content-length", "lots")]);
        assert!(!content_length_exceeds(&hs, 100));
    }

    #[test]
    fn resolve_declared_maps_the_exact_rejections_and_canonical_mime() {
        // No declaration / empty declaration → Missing (R2-B4 exact type).
        assert_eq!(resolve_declared(None), Err(DeclaredRejection::Missing));
        assert_eq!(resolve_declared(Some("")), Err(DeclaredRejection::Missing));
        // Not on the allowlist → Unsupported.
        assert_eq!(
            resolve_declared(Some("text/html")),
            Err(DeclaredRejection::Unsupported)
        );
        // Sniffable kinds record the canonical mime (R2-B1).
        let (declared, mime) = resolve_declared(Some("image/jpg; charset=binary")).unwrap();
        assert_eq!(declared, Declared::Sniff(sniff::SniffKind::Jpeg));
        assert_eq!(mime, "image/jpeg");
        // The passthrough keeps its declared octet-stream, lowercased.
        let (declared, mime) = resolve_declared(Some("Application/Octet-Stream")).unwrap();
        assert_eq!(declared, Declared::Passthrough);
        assert_eq!(mime, "application/octet-stream");
    }

    #[test]
    fn sniff_gate_and_digest_check_answer_the_comparison() {
        let png_head: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        assert!(content_mismatches(
            Declared::Sniff(sniff::SniffKind::Jpeg),
            png_head
        ));
        assert!(!content_mismatches(
            Declared::Sniff(sniff::SniffKind::Png),
            png_head
        ));
        // The passthrough never sniffs.
        assert!(!content_mismatches(Declared::Passthrough, png_head));

        assert!(digest_mismatches(Some(&"a".repeat(64)), &"b".repeat(64)));
        assert!(!digest_mismatches(Some(&"a".repeat(64)), &"a".repeat(64)));
        assert!(
            !digest_mismatches(None, &"b".repeat(64)),
            "no declaration → nothing to mismatch"
        );
    }
}
