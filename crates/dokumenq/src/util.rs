//! Small shared helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

/// Current unix epoch seconds. Falls back to 0 if the clock is before the
/// epoch rather than panicking; such a clock makes every signature expired,
/// which fails closed (§5.2).
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Current unix epoch milliseconds — the snapshot filename stamp (§5.6):
/// sub-second precision so an hourly snapshot and an operator-triggered run
/// in the same second never overwrite each other.
pub fn unix_now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Fresh ULID string — the §6 id vocabulary (doc ids minted at authorize
/// time, app ids, and the per-request `request_id` correlation id).
pub fn new_ulid() -> String {
    ulid::Ulid::generate().to_string()
}

/// SHA-256 digest bytes.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// SHA-256 as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_digest(data))
}

/// Max length of a stored (sanitized) filename.
const FILENAME_MAX_BYTES: usize = 128;
/// Fallback filename when the upload carries none (§5.3 sanitization).
pub const FALLBACK_FILENAME: &str = "upload.bin";

/// Strips an upload filename to a sanitized basename (§5.3: "filenames
/// stripped to sanitized basenames"): path components removed, control
/// characters and quotes removed, trimmed and length-capped. Always
/// non-empty (falls back to [`FALLBACK_FILENAME`]), so it is safe to embed
/// in a Content-Disposition header value between quotes.
pub fn sanitize_filename(raw: &str) -> String {
    let basename = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(FALLBACK_FILENAME)
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\'')
        .collect::<String>()
        .trim()
        .trim_end_matches('.')
        .to_string();
    // Byte cap, popped on char boundaries (str::pop never splits a char).
    let mut basename = basename;
    while basename.len() > FILENAME_MAX_BYTES {
        basename.pop();
    }
    if basename.is_empty() || basename == ".." {
        FALLBACK_FILENAME.to_string()
    } else {
        basename
    }
}

/// Bounds an attacker-controlled string (query parameter, path segment)
/// before it enters an audit row: non-empty, short, separator- and
/// control-free. Returns None when the value is unfit for the audit log —
/// the row is then written without that field (§5.5 still records the
/// action, node, IP and result).
pub fn audit_bounded(value: &str) -> Option<&str> {
    let fit = !value.is_empty()
        && value.len() <= 128
        && !value.contains('|')
        && !value.chars().any(char::is_control);
    fit.then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn unix_now_is_plausible() {
        assert!(unix_now() > 1_700_000_000);
    }

    /// §5.3: filenames are stripped to sanitized basenames.
    #[test]
    fn sanitize_filename_strips_to_safe_basenames() {
        assert_eq!(sanitize_filename("report.pdf"), "report.pdf");
        assert_eq!(sanitize_filename("/etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Users\\x\\cv.docx"), "cv.docx");
        assert_eq!(sanitize_filename("..\\..\\secret"), "secret");
        assert_eq!(sanitize_filename("weird\"name\".txt"), "weirdname.txt");
        assert_eq!(sanitize_filename("nul\x00byte.txt"), "nulbyte.txt");
        assert_eq!(sanitize_filename("  spaced .png  "), "spaced .png");
        assert_eq!(sanitize_filename(""), FALLBACK_FILENAME);
        assert_eq!(sanitize_filename("///"), FALLBACK_FILENAME);
        assert_eq!(sanitize_filename("."), FALLBACK_FILENAME);
        assert_eq!(sanitize_filename(".."), FALLBACK_FILENAME);
        assert_eq!(sanitize_filename("..."), FALLBACK_FILENAME);
        let long = "a".repeat(500);
        assert_eq!(sanitize_filename(&long).len(), 128);
    }

    #[test]
    fn audit_bounded_rejects_unfit_values() {
        assert_eq!(audit_bounded("ok-value"), Some("ok-value"));
        assert_eq!(audit_bounded(""), None);
        assert_eq!(audit_bounded("with|pipe"), None);
        assert_eq!(audit_bounded("new\nline"), None);
        assert_eq!(audit_bounded(&"x".repeat(129)), None);
        assert_eq!(audit_bounded(&"x".repeat(128)).map(str::len), Some(128));
    }
}
