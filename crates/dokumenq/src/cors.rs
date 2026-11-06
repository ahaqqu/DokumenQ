//! CORS origin policy (DESIGN.md §2.6): the browser transfer contract. The
//! allowlist lives per app (`app_credentials.allowed_origins`, set at
//! registration, admin-visible); byte endpoints echo a MATCHED origin —
//! never `*` when an allowlist exists — and answer no CORS headers for apps
//! without one (those apps are server-side/Mode A only).
//!
//! This module owns the one origin grammar: registration validates and
//! normalizes origin strings here, so the byte path can compare a request's
//! `Origin` header against stored values verbatim without ever parsing
//! attacker input twice (and so a sloppy origin can never enter the
//! manifest, where it would silently widen the app's browser reach).

/// A validated origin: `scheme://host[:port]` with an http(s) scheme, no
/// path, query, fragment, or credentials. Stored in this normalized
/// lowercase-scheme form so a match test is an exact string comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(String);

impl Origin {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why an origin string is unusable as an allowlist entry (§2.6). The
/// message is shown to the admin operator at registration — it names the
/// exact fault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct OriginError(pub String);

/// Validates and normalizes an origin string (§2.6 allowlist entry):
/// http(s) scheme, host present, no path/query/fragment/userinfo, port
/// optional. `null` (the value some browsers send for opaque origins) is
/// not allowlistable — a null origin cannot be matched reliably, and an
/// allowlist entry that never matches is a misconfiguration.
pub fn validate_origin(raw: &str) -> Result<Origin, OriginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OriginError("origin must not be empty".into()));
    }
    if trimmed.eq_ignore_ascii_case("null") {
        return Err(OriginError(
            "the opaque origin \"null\" cannot be allowlisted".into(),
        ));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| OriginError(format!("invalid origin {trimmed:?}: {e}")))?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(OriginError(format!("origin {trimmed:?} must be http(s)")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OriginError(format!(
            "origin {trimmed:?} must not carry credentials"
        )));
    }
    // Hosts are case-insensitive: normalize to lowercase so the exact
    // match against the Origin header never depends on the app's spelling.
    let host = parsed
        .host_str()
        .ok_or_else(|| OriginError(format!("origin {trimmed:?} must name a host")))?;
    let mut normalized = format!("{}://{}", parsed.scheme(), host.to_ascii_lowercase());
    if let Some(port) = parsed.port() {
        normalized.push(':');
        normalized.push_str(&port.to_string());
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(OriginError(format!(
            "origin {trimmed:?} must not carry a path"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OriginError(format!(
            "origin {trimmed:?} must not carry a query or fragment"
        )));
    }
    Ok(Origin(normalized))
}

/// Exact-match test of a request's Origin header against an allowlist
/// (§2.6): the allowlist holds normalized origins, the header is compared
/// case-insensitively on scheme/host per the same grammar. Returns the
/// matched entry (echoed verbatim into `Access-Control-Allow-Origin`).
pub fn match_origin<'a>(origin: &str, allowlist: &'a [String]) -> Option<&'a str> {
    let candidate = match validate_origin(origin) {
        Ok(valid) => valid,
        Err(_) => return None,
    };
    allowlist
        .iter()
        .find(|allowed| allowed.eq_ignore_ascii_case(candidate.as_str()))
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_http_s_origins() {
        for (raw, expected) in [
            ("https://app.ahaqqu.com", "https://app.ahaqqu.com"),
            ("HTTPS://APP.ahaqqu.com", "https://app.ahaqqu.com"),
            ("http://localhost:5173", "http://localhost:5173"),
            ("https://app.ahaqqu.com/", "https://app.ahaqqu.com"),
        ] {
            assert_eq!(
                validate_origin(raw).map(|o| o.as_str().to_string()),
                Ok(expected.to_string()),
                "{raw}"
            );
        }
    }

    #[test]
    fn rejects_unusable_origins() {
        for bad in [
            "",
            "null",
            "ftp://app.ahaqqu.com",
            "https://user:pw@app.ahaqqu.com",
            "https://app.ahaqqu.com/path",
            "https://app.ahaqqu.com/?q=1",
            "https://app.ahaqqu.com/#frag",
            "app.ahaqqu.com",
            "https://",
        ] {
            assert!(validate_origin(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn match_is_exact_after_normalization() {
        let allowlist = vec!["https://app.ahaqqu.com".to_string()];
        assert_eq!(
            match_origin("HTTPS://APP.ahaqqu.com", &allowlist),
            Some("https://app.ahaqqu.com")
        );
        assert_eq!(match_origin("https://evil.example", &allowlist), None);
        assert_eq!(
            match_origin("https://app.ahaqqu.com.evil.example", &allowlist),
            None
        );
        assert_eq!(match_origin("null", &allowlist), None);
        assert_eq!(match_origin("", &allowlist), None);
    }
}
