//! Upload content-type hardening (DESIGN.md §5.3): "magic-byte sniff vs
//! declared mime — mismatch → reject (415), never override."
//!
//! The byte path accepts an explicit allowlist of declared media types:
//! sniffable types (whose content is verified against their magic bytes) and
//! `application/octet-stream` as the declared-untyped passthrough. Anything
//! else — including types that would be dangerous to serve inline, e.g.
//! `text/html` — is rejected as unsupported. A declared-but-different
//! content is rejected as a mismatch; the declared type is never overridden
//! by what the bytes look like.
//!
//! Two stages, two exact contracts (R2-B4): [`classify_declared`] only ever
//! fails with [`Unsupported`] (declaration not on the allowlist — checked
//! before the body is read); [`sniff_matches`] only ever answers the byte
//! comparison. Aliases (`image/jpg` → `image/jpeg`) normalize at this single
//! source of truth (R2-B1): the manifest records [`SniffKind::mime`] for
//! sniffable declarations, so what was verified is what gets stored and
//! served.

/// Sniffable media types: each has a deterministic magic-byte signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffKind {
    Jpeg,
    Png,
    Gif,
    Webp,
    Pdf,
    Zip,
    PlainText,
}

impl SniffKind {
    /// The canonical MIME type this kind verifies against — the single
    /// source of truth for what a sniffable declaration is recorded and
    /// served as (R2-B1: the `image/jpg` alias normalizes to `image/jpeg`).
    pub fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Pdf => "application/pdf",
            Self::Zip => "application/zip",
            Self::PlainText => "text/plain",
        }
    }
}

/// What the byte path does with a declared Content-Type (§5.3 allowlist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declared {
    /// Sniff the upload head and require it to match this type.
    Sniff(SniffKind),
    /// `application/octet-stream`: no magic to check; accepted as-is.
    Passthrough,
}

/// The declaration-stage failure (R2-B4): the declared type is not on the
/// §5.3 allowlist. Rejected before the body is read. The sniff stage has no
/// error — [`sniff_matches`] answers the comparison directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsupported;

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("declared media type is not on the allowlist")
    }
}

/// Strips parameters (`; charset=…`) and trims the bare MIME type from a
/// Content-Type header value (case is preserved; callers lowercase).
pub fn bare_mime(content_type: &str) -> &str {
    let bare = content_type.split(';').next().unwrap_or("");
    bare.trim()
}

/// Classifies a declared Content-Type header value against the §5.3
/// allowlist. Unknown/unparsable declarations are [`Unsupported`]. This
/// inspects only the declared string — it can never speak about the bytes
/// (that is [`sniff_matches`]' job), which is why its error type is exact.
pub fn classify_declared(content_type: &str) -> Result<Declared, Unsupported> {
    match bare_mime(content_type).to_ascii_lowercase().as_str() {
        "image/jpeg" | "image/jpg" => Ok(Declared::Sniff(SniffKind::Jpeg)),
        "image/png" => Ok(Declared::Sniff(SniffKind::Png)),
        "image/gif" => Ok(Declared::Sniff(SniffKind::Gif)),
        "image/webp" => Ok(Declared::Sniff(SniffKind::Webp)),
        "application/pdf" => Ok(Declared::Sniff(SniffKind::Pdf)),
        "application/zip" => Ok(Declared::Sniff(SniffKind::Zip)),
        "text/plain" => Ok(Declared::Sniff(SniffKind::PlainText)),
        "application/octet-stream" => Ok(Declared::Passthrough),
        _ => Err(Unsupported),
    }
}

/// Checks an upload's head bytes against the declared type. `head` is the
/// first chunk (at least 12 bytes when available; WebP needs 12).
pub fn sniff_matches(kind: SniffKind, head: &[u8]) -> bool {
    match kind {
        SniffKind::Jpeg => head.starts_with(&[0xFF, 0xD8, 0xFF]),
        // PNG signature: 89 50 4E 47 0D 0A 1A 0A
        SniffKind::Png => head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        SniffKind::Gif => head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a"),
        SniffKind::Webp => head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP",
        SniffKind::Pdf => head.starts_with(b"%PDF-"),
        SniffKind::Zip => head.starts_with(&[0x50, 0x4B, 0x03, 0x04]), // PK\x03\x04
        SniffKind::PlainText => is_probable_text(head),
    }
}

/// `text/plain` has no magic bytes; the sniff is a conservative negative
/// check — UTF-8 decodable, no control characters beyond tab/LF/CR/FF, and
/// not starting with a Unicode byte-order mark pattern of a binary container.
fn is_probable_text(head: &[u8]) -> bool {
    if head.is_empty() {
        return false;
    }
    std::str::from_utf8(head).is_ok_and(|s| {
        s.chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r' | '\u{0C}'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG_HEAD: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];

    #[test]
    fn allowlisted_types_classify() {
        for (value, expected) in [
            ("image/png", Declared::Sniff(SniffKind::Png)),
            ("image/jpeg", Declared::Sniff(SniffKind::Jpeg)),
            ("image/jpg", Declared::Sniff(SniffKind::Jpeg)),
            ("IMAGE/PNG", Declared::Sniff(SniffKind::Png)),
            ("application/pdf", Declared::Sniff(SniffKind::Pdf)),
            ("application/zip", Declared::Sniff(SniffKind::Zip)),
            ("text/plain", Declared::Sniff(SniffKind::PlainText)),
            ("application/octet-stream", Declared::Passthrough),
            (
                "text/plain; charset=utf-8",
                Declared::Sniff(SniffKind::PlainText),
            ),
        ] {
            assert_eq!(classify_declared(value), Ok(expected), "{value}");
        }
    }

    /// The allowlist is explicit: anything else is unsupported, including
    /// executable/script types that must never land or be served (§5.3).
    #[test]
    fn non_allowlisted_types_are_unsupported() {
        for value in [
            "text/html",
            "application/javascript",
            "video/mp4",
            "image/svg+xml",
            "application/json",
            "application/x-httpd-php",
            "",
            "not-a-mime",
        ] {
            assert_eq!(
                classify_declared(value),
                Err(Unsupported),
                "{value:?} must be rejected"
            );
        }
    }

    /// R2-B1: the canonical mime is the single source of truth for what a
    /// sniffable declaration is recorded and served as — aliases normalize
    /// through [`SniffKind::mime`].
    #[test]
    fn canonical_mime_normalizes_aliases() {
        assert_eq!(
            classify_declared("image/jpg").unwrap(),
            Declared::Sniff(SniffKind::Jpeg)
        );
        assert_eq!(SniffKind::Jpeg.mime(), "image/jpeg");
        for kind in [
            SniffKind::Jpeg,
            SniffKind::Png,
            SniffKind::Gif,
            SniffKind::Webp,
            SniffKind::Pdf,
            SniffKind::Zip,
            SniffKind::PlainText,
        ] {
            // Every canonical mime classifies back to its own kind — the
            // recorded value can never itself be an alias.
            assert_eq!(
                classify_declared(kind.mime()),
                Ok(Declared::Sniff(kind)),
                "{kind:?} mime must round-trip"
            );
        }
    }

    #[test]
    fn magic_bytes_match_declared_types() {
        let cases: [(SniffKind, &[u8], bool); 7] = [
            (SniffKind::Jpeg, &[0xFF, 0xD8, 0xFF, 0xE0], true),
            (SniffKind::Jpeg, PNG_HEAD, false),
            (SniffKind::Png, PNG_HEAD, true),
            (SniffKind::Gif, b"GIF89a\x01\x00", true),
            (SniffKind::Gif, b"GIF88a", false),
            (SniffKind::Webp, b"RIFF\x00\x00\x00\x00WEBPVP8 ", true),
            (SniffKind::Webp, b"RIFF\x00\x00\x00\x00WAVE", false),
        ];
        for (kind, head, expected) in cases {
            assert_eq!(sniff_matches(kind, head), expected, "{kind:?}");
        }
        assert!(sniff_matches(SniffKind::Pdf, b"%PDF-1.7\n..."));
        assert!(!sniff_matches(SniffKind::Pdf, b"not a pdf"));
        assert!(sniff_matches(
            SniffKind::Zip,
            &[0x50, 0x4B, 0x03, 0x04, 0x14]
        ));
        assert!(!sniff_matches(SniffKind::Zip, &[0x50, 0x4B, 0x05, 0x06]));
        // WebP needs 12 bytes: a 4-byte "RIFF" alone is not WebP.
        assert!(!sniff_matches(SniffKind::Webp, b"RIFF"));
    }

    #[test]
    fn plain_text_sniff_is_conservative() {
        assert!(sniff_matches(
            SniffKind::PlainText,
            b"hello world\nsecond line"
        ));
        assert!(sniff_matches(
            SniffKind::PlainText,
            "héllo wörld — ünicode".as_bytes()
        ));
        assert!(!sniff_matches(SniffKind::PlainText, PNG_HEAD));
        assert!(!sniff_matches(SniffKind::PlainText, b"text\x00null"));
        assert!(!sniff_matches(SniffKind::PlainText, b"\x01\x02"));
        assert!(!sniff_matches(SniffKind::PlainText, b""));
        // Truncated UTF-8 is not text.
        assert!(!sniff_matches(SniffKind::PlainText, &[0xC3, 0x28]));
        // Tab/LF/CR/FF are allowed control characters.
        assert!(sniff_matches(SniffKind::PlainText, b"a\tb\nc\rd\x0Ce"));
    }

    #[test]
    fn bare_mime_strips_parameters() {
        assert_eq!(bare_mime("text/plain; charset=utf-8"), "text/plain");
        assert_eq!(bare_mime("  image/png "), "image/png");
        assert_eq!(bare_mime("application/pdf"), "application/pdf");
        assert_eq!(bare_mime(""), "");
    }
}
