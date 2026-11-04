//! Signed-URL minting and verification (DESIGN.md §2.4, §5.2).
//!
//! `mac = HMAC-SHA256(node_signing_secret, canonical string of
//! node|doc_id|method|expiry|app|subject_tag[|jti])`, carried in
//! `https://<node>/v1/o/<doc_id>?m=get|put&e=<unix>&a=<app>&u=<subject_tag>&mac=<b64url>`.
//!
//! Verification is fail-closed: malformed, tampered, expired, wrong-node,
//! wrong-method, and wrong-key signatures are all rejected (§5.2).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<sha2::Sha256>;

/// Hard cap on any signed-URL TTL (§5.2: TTL ≤ 300 s; §7.3 config knob).
pub const TTL_MAX_HARD_CAP_SECS: u64 = 300;
/// Default TTL when the authorize request omits `ttl` (§2.4).
pub const DEFAULT_TTL_SECS: u64 = 120;

/// Byte methods a signed URL may be scoped to. Method-scoped: a PUT URL
/// cannot GET and vice versa (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Put,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Put => "put",
        }
    }
}

impl<'de> Deserialize<'de> for Method {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "get" => Ok(Self::Get),
            "put" => Ok(Self::Put),
            other => Err(serde::de::Error::unknown_variant(other, &["get", "put"])),
        }
    }
}

/// Per-node HMAC signing key, loaded from its root-owned 0600 file (§5.2,
/// §5.9) and zeroized on drop. Never logged, never serialized — the Debug
/// impl is redacted on purpose.
#[derive(Clone)]
pub struct SigningKey(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

impl SigningKey {
    pub fn from_file(path: &std::path::Path) -> Result<Self, crate::config::SecretsError> {
        let bytes = std::fs::read(path).map_err(|e| {
            crate::config::SecretsError::SigningSecretRead(
                path.display().to_string(),
                e.to_string(),
            )
        })?;
        let mut bytes = bytes;
        while bytes.last().is_some_and(u8::is_ascii_whitespace) {
            bytes.pop();
        }
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, crate::config::SecretsError> {
        if bytes.len() < MIN_KEY_BYTES {
            return Err(crate::config::SecretsError::SigningSecretTooShort);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    fn expose(&self) -> &[u8] {
        &self.0
    }
}

const MIN_KEY_BYTES: usize = 32;

/// The node's signing context: key + identity + public base URL + TTL cap.
#[derive(Clone)]
pub struct Signer {
    key: SigningKey,
    node_id: String,
    base_url: String,
    ttl_max: u64,
}

#[derive(Debug, Clone)]
pub struct MintRequest<'a> {
    pub method: Method,
    pub doc_id: &'a str,
    pub app_id: &'a str,
    pub subject: &'a str,
    /// Client-requested TTL; clamped to [`Signer`]'s cap (§2.4: "capped").
    pub ttl_secs: Option<u64>,
    /// Nonce id for single-use URLs; v1 mints without (§9 Q7).
    pub jti: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct SignedUrl {
    pub url: String,
    pub doc_id: String,
    pub method: Method,
    pub expires_at: i64,
    pub node: String,
    pub subject_tag: String,
    pub jti: Option<String>,
}

/// A parsed signed-URL token. `doc_id` comes from the request path
/// (`/v1/o/{doc_id}`); the rest from the query string (§2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlToken {
    pub method: Method,
    pub doc_id: String,
    pub expires_at: i64,
    pub app_id: String,
    pub subject_tag: String,
    pub jti: Option<String>,
    mac: Vec<u8>,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    #[error("malformed signed URL")]
    Malformed,
    #[error("signature mismatch")]
    BadSignature,
    #[error("signature expired")]
    Expired,
    #[error("method not covered by this signature")]
    MethodMismatch,
}

/// Canonical-string fields must be non-empty and free of `|`: the canonical
/// string is `|`-joined without escaping (§2.4), so a separator or an empty
/// value could shift segments and re-align a re-parsed token's canonical
/// string. Today's inputs are well-formed by construction (ULID doc_ids,
/// server-generated `app_<ulid>` app_ids, hex subject_tags, fixed-alphabet
/// methods, i64 expiries) — but the `/v1/o/{doc_id}` byte path will feed
/// attacker-controlled doc_ids into both [`Signer::mint`] and
/// [`UrlToken::parse`], so the invariant is enforced explicitly at both ends
/// instead of resting on upstream alphabet constraints.
fn validate_canonical_field(value: &str) -> Result<(), VerifyError> {
    if value.is_empty() || value.contains('|') {
        return Err(VerifyError::Malformed);
    }
    Ok(())
}

impl Signer {
    pub fn new(key: SigningKey, node_id: String, base_url: String, ttl_max: u64) -> Self {
        Self {
            key,
            node_id,
            base_url,
            ttl_max: ttl_max.clamp(1, TTL_MAX_HARD_CAP_SECS),
        }
    }

    fn mac_bytes(&self, canonical: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(self.key.expose()).expect("HMAC accepts any key length");
        mac.update(canonical);
        mac.finalize().into_bytes().into()
    }

    /// Truncated HMAC of the subject (§2.4): lets audit correlate activity
    /// without putting raw user identifiers into URLs or logs. Keyed by the
    /// node signing secret, domain-separated, truncated to 64 bits.
    pub fn subject_tag(&self, subject: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(self.key.expose()).expect("HMAC accepts any key length");
        mac.update(b"subject-tag:");
        mac.update(subject.as_bytes());
        hex::encode(mac.finalize().into_bytes())[..16].to_string()
    }

    fn canonical(&self, token: &UrlToken) -> Vec<u8> {
        let mut s = format!(
            "{}|{}|{}|{}|{}|{}",
            self.node_id,
            token.doc_id,
            token.method.as_str(),
            token.expires_at,
            token.app_id,
            token.subject_tag,
        );
        if let Some(jti) = &token.jti {
            s.push('|');
            s.push_str(jti);
        }
        s.into_bytes()
    }

    /// Mints a signed URL. `doc_id` is app-supplied for GETs and a fresh
    /// ULID for PUTs (minted at authorize time, §4.1). Fails closed on
    /// fields that could not survive a parse round trip (see
    /// [`validate_canonical_field`]); `subject` needs no such check — it
    /// enters the canonical string only as the HMAC-derived hex tag.
    pub fn mint(&self, req: MintRequest<'_>, now_unix: i64) -> Result<SignedUrl, VerifyError> {
        validate_canonical_field(req.doc_id)?;
        validate_canonical_field(req.app_id)?;
        if let Some(jti) = req.jti {
            validate_canonical_field(jti)?;
        }
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_TTL_SECS)
            .clamp(1, self.ttl_max);
        let expires_at = now_unix.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
        let subject_tag = self.subject_tag(req.subject);
        let token = UrlToken {
            method: req.method,
            doc_id: req.doc_id.to_string(),
            expires_at,
            app_id: req.app_id.to_string(),
            subject_tag: subject_tag.clone(),
            jti: req.jti.map(ToOwned::to_owned),
            mac: Vec::new(),
        };
        let mac_b64 = URL_SAFE_NO_PAD.encode(self.mac_bytes(&self.canonical(&token)));
        let mut url = format!(
            "{}/v1/o/{}?m={}&e={}&a={}&u={}&mac={}",
            self.base_url,
            token.doc_id,
            token.method.as_str(),
            token.expires_at,
            token.app_id,
            subject_tag,
            mac_b64
        );
        if let Some(jti) = &token.jti {
            url.push_str("&jti=");
            url.push_str(jti);
        }
        Ok(SignedUrl {
            url,
            doc_id: token.doc_id,
            method: token.method,
            expires_at,
            node: self.node_id.clone(),
            subject_tag,
            jti: token.jti,
        })
    }

    /// Verifies a token against this node. Fail-closed order: malformed →
    /// signature → expiry → method (§5.2). The app-scoping check (signature
    /// app must match the document's app) is enforced by the caller against
    /// the manifest row (§5.2).
    pub fn verify(
        &self,
        token: &UrlToken,
        expected: Method,
        now_unix: i64,
    ) -> Result<UrlToken, VerifyError> {
        if token.mac.len() != 32 {
            return Err(VerifyError::BadSignature);
        }
        let expected_mac = self.mac_bytes(&self.canonical(token));
        if !bool::from(expected_mac.as_slice().ct_eq(token.mac.as_slice())) {
            return Err(VerifyError::BadSignature);
        }
        if now_unix >= token.expires_at {
            return Err(VerifyError::Expired);
        }
        if token.method != expected {
            return Err(VerifyError::MethodMismatch);
        }
        Ok(token.clone())
    }
}

impl UrlToken {
    /// Parses a `/v1/o/{doc_id}` request: `doc_id` from the path, the
    /// signature parameters from the query string (§2.4). The byte-path
    /// routes will feed both from the incoming request, so every
    /// canonical-string field is rejected when empty or `|`-bearing (see
    /// [`validate_canonical_field`]); `m`/`e`/`mac` are covered by their
    /// existing decode/parse checks.
    pub fn parse(path_doc_id: &str, query: &str) -> Result<Self, VerifyError> {
        validate_canonical_field(path_doc_id)?;
        let mut method = None;
        let mut expires_at = None;
        let mut app_id = None;
        let mut subject_tag = None;
        let mut mac = None;
        let mut jti = None;

        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or(VerifyError::Malformed)?;
            match k {
                "m" if method.is_none() => method = Some(v),
                "e" if expires_at.is_none() => expires_at = Some(v),
                "a" if app_id.is_none() => app_id = Some(v),
                "u" if subject_tag.is_none() => subject_tag = Some(v),
                "mac" if mac.is_none() => mac = Some(v),
                "jti" if jti.is_none() => jti = Some(v.to_string()),
                _ => {}
            }
        }

        let method = match method.ok_or(VerifyError::Malformed)? {
            "get" => Method::Get,
            "put" => Method::Put,
            _ => return Err(VerifyError::Malformed),
        };
        let expires_at: i64 = expires_at
            .ok_or(VerifyError::Malformed)?
            .parse()
            .map_err(|_| VerifyError::Malformed)?;
        let app_id = app_id.ok_or(VerifyError::Malformed)?.to_string();
        let subject_tag = subject_tag.ok_or(VerifyError::Malformed)?.to_string();
        validate_canonical_field(&app_id)?;
        validate_canonical_field(&subject_tag)?;
        if let Some(jti) = &jti {
            validate_canonical_field(jti)?;
        }
        let mac_b64 = mac.ok_or(VerifyError::Malformed)?;
        let mac = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| VerifyError::Malformed)?;

        Ok(Self {
            method,
            doc_id: path_doc_id.to_string(),
            expires_at,
            app_id,
            subject_tag,
            jti,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(node: &str, key_byte: u8) -> Signer {
        Signer::new(
            SigningKey::from_bytes(vec![key_byte; 32]).unwrap(),
            node.to_string(),
            "https://dokumenq.ahaqqu.com".to_string(),
            TTL_MAX_HARD_CAP_SECS,
        )
    }

    const NOW: i64 = 1_800_000_000;

    fn mint(signer: &Signer, method: Method, ttl: Option<u64>) -> SignedUrl {
        signer
            .mint(
                MintRequest {
                    method,
                    doc_id: "01JEXAMPLEDOCID0000000000",
                    app_id: "app_test",
                    subject: "household:1",
                    ttl_secs: ttl,
                    jti: None,
                },
                NOW,
            )
            .expect("mintable")
    }

    fn token_of(minted: &SignedUrl) -> UrlToken {
        let (path, query) = minted.url.split_once('?').expect("query string");
        let doc_id = path.rsplit('/').next().expect("path doc id");
        UrlToken::parse(doc_id, query).expect("parseable token")
    }

    #[test]
    fn minted_url_round_trips_through_verification() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        assert!(
            minted
                .url
                .starts_with("https://dokumenq.ahaqqu.com/v1/o/01JEXAMPLEDOCID0000000000?m=get&e=")
        );
        assert_eq!(
            minted.expires_at - NOW,
            i64::try_from(DEFAULT_TTL_SECS).unwrap()
        );

        let token = token_of(&minted);
        let verified = s.verify(&token, Method::Get, NOW + 10).unwrap();
        assert_eq!(verified.doc_id, "01JEXAMPLEDOCID0000000000");
        assert_eq!(verified.app_id, "app_test");
        assert_eq!(verified.method, Method::Get);
    }

    #[test]
    fn ttl_is_clamped_to_cap() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, Some(10_000));
        assert_eq!(
            minted.expires_at - NOW,
            i64::try_from(TTL_MAX_HARD_CAP_SECS).unwrap()
        );
    }

    #[test]
    fn tampered_mac_is_rejected() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        let mut token = token_of(&minted);
        token.mac[0] ^= 0xFF;
        assert_eq!(
            s.verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn tampered_expiry_is_rejected() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        let mut token = token_of(&minted);
        token.expires_at += 3600; // extend validity without re-signing
        assert_eq!(
            s.verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn expired_signature_fails_closed() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, Some(10));
        let token = token_of(&minted);
        assert_eq!(
            s.verify(&token, Method::Get, NOW + 10),
            Err(VerifyError::Expired)
        );
    }

    #[test]
    fn signature_is_method_scoped() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Put, None);
        let token = token_of(&minted);
        assert!(s.verify(&token, Method::Put, NOW).is_ok());
        assert_eq!(
            s.verify(&token, Method::Get, NOW),
            Err(VerifyError::MethodMismatch)
        );
    }

    #[test]
    fn signature_is_node_and_key_scoped() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        let token = token_of(&minted);
        // Different node id (same key): canonical string differs.
        assert_eq!(s.verify(&token, Method::Get, NOW), Ok(token.clone()));
        assert_eq!(
            signer("n2", 0x42).verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
        // Different key (same node id): HMAC differs.
        assert_eq!(
            signer("n1", 0x43).verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn malformed_query_is_rejected() {
        for bad in [
            "m=get&e=1&a=app&u=tag",                   // missing mac
            "m=get&e=notanumber&a=app&u=tag&mac=AAAA", // bad expiry
            "m=fly&e=1&a=app&u=tag&mac=AAAA",          // unknown method
            "m=get&e=1&a=app&u=tag&mac=!!!!",          // undecodable mac
            "m=get&e=1&u=tag&mac=AAAA",                // missing app
        ] {
            assert_eq!(
                UrlToken::parse("doc", bad).unwrap_err(),
                VerifyError::Malformed,
                "query: {bad}"
            );
        }
    }

    /// The canonical string is `|`-joined without escaping, so every
    /// canonical field must be non-empty and `|`-free at parse — the
    /// `/v1/o/{doc_id}` byte path feeds attacker-controlled values here.
    #[test]
    fn parse_rejects_empty_and_separator_fields() {
        for (doc_id, query) in [
            ("", "m=get&e=1&a=app&u=tag&mac=AAAA"), // empty path doc_id
            ("do|c", "m=get&e=1&a=app&u=tag&mac=AAAA"), // | in path doc_id
            ("doc", "m=get&e=1&a=&u=tag&mac=AAAA"), // empty app_id
            ("doc", "m=get&e=1&a=ap|p&u=tag&mac=AAAA"), // | in app_id
            ("doc", "m=get&e=1&a=app&u=&mac=AAAA"), // empty subject_tag
            ("doc", "m=get&e=1&a=app&u=ta|g&mac=AAAA"), // | in subject_tag
            ("doc", "m=get&e=1&a=app&u=tag&mac=AAAA&jti="), // empty jti
            ("doc", "m=get&e=1&a=app&u=tag&mac=AAAA&jti=no|ce"), // | in jti
        ] {
            assert_eq!(
                UrlToken::parse(doc_id, query).unwrap_err(),
                VerifyError::Malformed,
                "doc_id: {doc_id:?}, query: {query}"
            );
        }
    }

    /// Mirror of the parse-side check: mint refuses to sign inputs that
    /// could not survive a parse round trip.
    #[test]
    fn mint_rejects_empty_and_separator_fields() {
        let s = signer("n1", 0x42);
        let base = MintRequest {
            method: Method::Get,
            doc_id: "doc",
            app_id: "app_test",
            subject: "household:1",
            ttl_secs: None,
            jti: None,
        };
        for bad in [
            MintRequest {
                doc_id: "",
                ..base.clone()
            },
            MintRequest {
                doc_id: "do|c",
                ..base.clone()
            },
            MintRequest {
                app_id: "",
                ..base.clone()
            },
            MintRequest {
                app_id: "ap|p",
                ..base.clone()
            },
            MintRequest {
                jti: Some(""),
                ..base.clone()
            },
            MintRequest {
                jti: Some("no|ce"),
                ..base
            },
        ] {
            assert_eq!(
                s.mint(bad, NOW).unwrap_err(),
                VerifyError::Malformed,
                "mint must reject the input"
            );
        }
    }

    #[test]
    fn subject_tag_is_stable_and_subject_specific() {
        let s = signer("n1", 0x42);
        let t1 = s.subject_tag("household:1");
        assert_eq!(t1, s.subject_tag("household:1"));
        assert_ne!(t1, s.subject_tag("household:2"));
        assert_eq!(t1.len(), 16);
        assert_ne!(t1, signer("n1", 0x43).subject_tag("household:1"));
        // Raw subject never appears in the tag or the URL.
        let minted = mint(&s, Method::Get, None);
        assert!(!minted.url.contains("household"));
        assert_eq!(minted.subject_tag, t1);
    }

    #[test]
    fn short_signing_keys_are_rejected() {
        assert!(SigningKey::from_bytes(vec![0u8; 31]).is_err());
        assert!(SigningKey::from_bytes(vec![0u8; 32]).is_ok());
    }

    #[test]
    fn jti_enters_canonical_and_url() {
        let s = signer("n1", 0x42);
        let with_jti = s
            .mint(
                MintRequest {
                    method: Method::Get,
                    doc_id: "doc",
                    app_id: "app",
                    subject: "subject",
                    ttl_secs: None,
                    jti: Some("nonce-1"),
                },
                NOW,
            )
            .expect("mintable");
        assert!(with_jti.url.contains("&jti=nonce-1"));
        let token = token_of(&with_jti);
        assert_eq!(token.jti.as_deref(), Some("nonce-1"));
        assert!(s.verify(&token, Method::Get, NOW).is_ok());
        // A jti'd signature without the jti in the canonical string fails.
        let mut stripped = token.clone();
        stripped.jti = None;
        assert_eq!(
            s.verify(&stripped, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
    }
}
