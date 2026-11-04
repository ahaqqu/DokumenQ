//! Canonical-string field policy (DESIGN.md §2.4, §5.2).
//!
//! The signed-URL canonical string is `|`-joined without escaping (§2.4), so
//! every field that enters it must be non-empty, `|`-free, control-char-free
//! and length-capped: a separator or an empty value could shift segments and
//! re-align a re-parsed token's canonical string, and control characters or
//! oversized values would smuggle noise into URLs and audit rows. The same
//! policy guards client-supplied values that will become canonical fields
//! (e.g. the authorize-time `collection` label) and normalizes digest
//! fields so mint and parse build identical canonical strings.
//!
//! Extracted from `signing.rs` (R2-B5 of issue #5): mint, parse, and any
//! future signed parameter all consume this one policy.

use thiserror::Error;

/// Length cap on any canonical-string field. Real inputs are far shorter
/// (ULID doc_ids, `app_<ulid>` app_ids, 16-hex subject tags, 64-hex
/// sha256); the cap keeps attacker-controlled values from bloating
/// canonical strings, URLs, and audit rows.
pub const CANONICAL_FIELD_MAX: usize = 128;

/// The canonical-field invariant is violated (empty, oversized, `|`-bearing
/// or control-bearing). [`crate::signing`] maps this onto
/// `VerifyError::Malformed` so a policy violation is indistinguishable from
/// any other malformed token (§5.2 fail-closed).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("malformed canonical field")]
pub struct CanonicalFieldError;

/// Validates one canonical-string field (§5.2 hardening, PR #4 A3). Today's
/// mint-side inputs are well-formed by construction (ULID doc_ids,
/// server-generated `app_<ulid>` app_ids, hex subject_tags, fixed-alphabet
/// methods, i64 expiries) — but the `/v1/o/{doc_id}` byte path feeds
/// attacker-controlled doc_ids into both mint and parse, so the invariant is
/// enforced explicitly at both ends instead of resting on upstream alphabet
/// constraints.
pub fn validate_canonical_field(value: &str) -> Result<(), CanonicalFieldError> {
    if value.is_empty()
        || value.len() > CANONICAL_FIELD_MAX
        || value.contains('|')
        || value.chars().any(char::is_control)
    {
        return Err(CanonicalFieldError);
    }
    Ok(())
}

/// Public validation for client-supplied values that will become canonical
/// fields (e.g. the authorize-time `collection` label): same rules the mint
/// enforces, so a bad value is a typed 400 before mint is ever reached.
pub fn valid_canonical_field(value: &str) -> bool {
    validate_canonical_field(value).is_ok()
}

/// Declared digest field (§6 upload descriptor): exactly 64 hex chars,
/// normalized to lowercase so mint and parse build the same canonical string.
pub fn normalize_sha256_field(value: &str) -> Option<String> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

/// Bound for a stored subject (§1 opaque, §3.2): identifiers that cannot
/// bloat manifest rows are also identifiers that cannot bloat the audit log
/// (§5.5 bounding vocabulary).
pub const SUBJECT_MAX_BYTES: usize = 128;

/// Normalizes and validates an app-supplied subject (§1: opaque, app-owned;
/// §3.2: stored on `documents.owner_subject`): trimmed, non-empty, at most
/// [`SUBJECT_MAX_BYTES`] bytes, control-char-free. ONE normalization for
/// every surface that touches a subject — `/v1/authorize` (the byte path's
/// tag is derived from it), the app-token upload (stores it raw with
/// `subject_kind='raw'`), and the documents list `subject` filter (matches
/// both shapes) — so one app-supplied string is ONE subject everywhere
/// (R5-A2: a trimmed store next to an untrimmed authorize or list filter
/// would silently split identities and empty pages per path).
pub fn normalize_subject_field(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    let fit = !trimmed.is_empty()
        && trimmed.len() <= SUBJECT_MAX_BYTES
        && !trimmed.chars().any(char::is_control);
    fit.then_some(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_well_formed_fields() {
        assert_eq!(
            validate_canonical_field("01JEXAMPLEDOCID0000000000"),
            Ok(())
        );
        assert_eq!(validate_canonical_field("app_01hx"), Ok(()));
        // Collection labels are opaque app strings (§2.3): spaces and
        // specials other than the separator are fine.
        assert_eq!(validate_canonical_field("vault docs #1"), Ok(()));
        assert_eq!(
            validate_canonical_field(&"a".repeat(CANONICAL_FIELD_MAX)),
            Ok(()),
            "the cap itself is acceptable"
        );
    }

    /// The canonical string is `|`-joined without escaping, so a field must
    /// be non-empty, separator-free, control-char-free and length-capped.
    #[test]
    fn rejects_empty_separator_control_and_overlong_fields() {
        assert!(validate_canonical_field("").is_err(), "empty");
        assert!(validate_canonical_field("do|c").is_err(), "separator");
        assert!(validate_canonical_field("do\nc").is_err(), "control");
        assert!(validate_canonical_field("do\u{7f}c").is_err(), "DEL");
        assert!(
            validate_canonical_field(&"a".repeat(CANONICAL_FIELD_MAX + 1)).is_err(),
            "overlong"
        );
        assert!(!valid_canonical_field("no|pe"));
        assert!(valid_canonical_field("ok"));
    }

    /// R5-A2: one subject normalization for every surface — trimmed,
    /// non-empty, bounded, control-free.
    #[test]
    fn normalize_subject_field_is_the_single_subject_policy() {
        assert_eq!(normalize_subject_field("household:1"), Some("household:1"));
        // Padded input normalizes to the same subject.
        assert_eq!(
            normalize_subject_field("  household:1  "),
            Some("household:1")
        );
        assert_eq!(
            normalize_subject_field("\thousehold:1\n"),
            Some("household:1")
        );
        // Empty / whitespace-only are unusable.
        assert_eq!(normalize_subject_field(""), None);
        assert_eq!(normalize_subject_field("   "), None);
        // Bounded (the cap itself is acceptable).
        assert_eq!(
            normalize_subject_field(&"s".repeat(SUBJECT_MAX_BYTES)),
            Some("s".repeat(SUBJECT_MAX_BYTES).as_str())
        );
        assert_eq!(
            normalize_subject_field(&"s".repeat(SUBJECT_MAX_BYTES + 1)),
            None
        );
        // Control characters are client errors, not stored noise.
        assert_eq!(normalize_subject_field("bad\nsubject"), None);
        assert_eq!(normalize_subject_field("bad\u{7f}subject"), None);
    }

    /// Digest fields are exactly 64 hex chars, lowercased so the canonical
    /// string is stable across mint and parse (§6 upload descriptor).
    #[test]
    fn normalize_sha256_field_demands_64_hex_and_lowercases() {
        assert_eq!(
            normalize_sha256_field(&"A1f".repeat(25)),
            None,
            "75 chars is not 64"
        );
        assert_eq!(normalize_sha256_field(&"a".repeat(63)), None);
        assert_eq!(normalize_sha256_field(&"a".repeat(65)), None);
        assert_eq!(normalize_sha256_field(&"g".repeat(64)), None);
        assert_eq!(normalize_sha256_field(""), None);
        assert_eq!(
            normalize_sha256_field(&"ABCDEF0123456789".repeat(4)),
            Some("abcdef0123456789".repeat(4)),
            "mixed case normalizes to lowercase"
        );
    }
}
