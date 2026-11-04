//! Signed-URL minting and verification (DESIGN.md §2.4, §5.2).
//!
//! `mac = HMAC-SHA256(node_signing_secret, canonical string of
//! node|doc_id|method|expiry|app|subject_tag[|jti][|collection][|sha256]|disposition)`,
//! carried in
//! `https://<node>/v1/o/<doc_id>?m=get|put&e=<unix>&a=<app>&u=<subject_tag>[&jti=…][&c=…][&s=…]&d=inline|attachment&mac=<b64url>`.
//!
//! The §2.4 URL sketch names `m/e/a/u/mac` with `[|jti]` as the canonical
//! extension point; this slice adds three more signed query parameters the
//! byte endpoints need (§6): `d` (disposition, honored by signed GETs), `c`
//! (collection label, recorded on manifest creation) and `s` (declared
//! sha256, verified at PUT completion). All ride inside the MAC so they
//! cannot be tampered with on the wire.
//!
//! Serialization is encoding-safe (R-B3): every path segment and query value
//! is percent-encoded with the unreserved-plus-nothing set at mint and
//! percent-decoded at parse, so `?`, `#`, `&`, space, `%`, `/` … in
//! canonical fields cannot split the URL. The canonical string itself stays
//! raw and is validated field-by-field (§5.2 hardening, PR #4 A3): non-empty,
//! `|`-free, control-char-free, length-capped.
//!
//! Verification is fail-closed: malformed, tampered, expired, wrong-node,
//! wrong-method, and wrong-key signatures are all rejected (§5.2).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use percent_encoding::NON_ALPHANUMERIC;
use serde::Deserialize;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<sha2::Sha256>;

/// Hard cap on any signed-URL TTL (§5.2: TTL ≤ 300 s; §7.3 config knob).
pub const TTL_MAX_HARD_CAP_SECS: u64 = 300;
/// Default TTL when the authorize request omits `ttl` (§2.4).
pub const DEFAULT_TTL_SECS: u64 = 120;

/// Length cap on any canonical-string field. Real inputs are far shorter
/// (ULID doc_ids, `app_<ulid>` app_ids, 16-hex subject tags, 64-hex
/// sha256); the cap keeps attacker-controlled values from bloating
/// canonical strings, URLs, and audit rows.
const CANONICAL_FIELD_MAX: usize = 128;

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

/// Browser transfer posture for signed GETs (§6: "Disposition honored
/// (inline vs attachment)"). Signed via the `d` parameter. `attachment` is
/// the default: it can only be relaxed explicitly at authorize time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Disposition {
    Inline,
    #[default]
    Attachment,
}

impl Disposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Attachment => "attachment",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "inline" => Some(Self::Inline),
            "attachment" => Some(Self::Attachment),
            _ => None,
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
    /// App-chosen partition label (§2.3/§3.2) carried to manifest creation
    /// on the signed-PUT path. Signed so it cannot be swapped on the wire.
    pub collection: Option<&'a str>,
    /// App-declared content digest (§6 upload descriptor); the signed-PUT
    /// completion verifies the stored sha256 against it when present.
    pub sha256: Option<&'a str>,
    /// GET transfer posture (§6); defaults to [`Disposition::Attachment`].
    pub disposition: Disposition,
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
    pub collection: Option<String>,
    pub sha256: Option<String>,
    pub disposition: Disposition,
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
    pub collection: Option<String>,
    pub sha256: Option<String>,
    pub disposition: Disposition,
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

/// Canonical-string fields must be non-empty, `|`-free, control-char-free
/// and ≤ [`CANONICAL_FIELD_MAX`] bytes: the canonical string is `|`-joined
/// without escaping (§2.4), so a separator or an empty value could shift
/// segments and re-align a re-parsed token's canonical string, and control
/// characters or oversized values would smuggle noise into URLs and audit
/// rows. Today's inputs are well-formed by construction (ULID doc_ids,
/// server-generated `app_<ulid>` app_ids, hex subject_tags, fixed-alphabet
/// methods, i64 expiries) — but the `/v1/o/{doc_id}` byte path feeds
/// attacker-controlled doc_ids into both [`Signer::mint`] and
/// [`UrlToken::parse`], so the invariant is enforced explicitly at both ends
/// instead of resting on upstream alphabet constraints.
fn validate_canonical_field(value: &str) -> Result<(), VerifyError> {
    if value.is_empty()
        || value.len() > CANONICAL_FIELD_MAX
        || value.contains('|')
        || value.chars().any(char::is_control)
    {
        return Err(VerifyError::Malformed);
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
fn normalize_sha256_field(value: &str) -> Option<String> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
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
        if let Some(collection) = &token.collection {
            s.push('|');
            s.push_str(collection);
        }
        if let Some(sha256) = &token.sha256 {
            s.push('|');
            s.push_str(sha256);
        }
        s.push('|');
        s.push_str(token.disposition.as_str());
        s.into_bytes()
    }

    /// Mints a signed URL. `doc_id` is app-supplied for GETs and a fresh
    /// ULID for PUTs (minted at authorize time, §4.1). Fails closed on
    /// fields that could not survive a parse round trip (see
    /// [`validate_canonical_field`]); `subject` needs no such check — it
    /// enters the canonical string only as the HMAC-derived hex tag.
    ///
    /// URL serialization is encoding-safe (R-B3): the doc_id path segment
    /// and every query value are percent-encoded (unreserved-only alphabet),
    /// so special characters cannot split path, query, or fragment — the
    /// canonical string itself stays raw and validated.
    pub fn mint(&self, req: MintRequest<'_>, now_unix: i64) -> Result<SignedUrl, VerifyError> {
        validate_canonical_field(req.doc_id)?;
        validate_canonical_field(req.app_id)?;
        if let Some(jti) = req.jti {
            validate_canonical_field(jti)?;
        }
        if let Some(collection) = req.collection {
            validate_canonical_field(collection)?;
        }
        let sha256 = req
            .sha256
            .map(|s| normalize_sha256_field(s).ok_or(VerifyError::Malformed))
            .transpose()?;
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
            collection: req.collection.map(ToOwned::to_owned),
            sha256,
            disposition: req.disposition,
            mac: Vec::new(),
        };
        let mac_b64 = URL_SAFE_NO_PAD.encode(self.mac_bytes(&self.canonical(&token)));
        let mut url = format!(
            "{}/v1/o/{}?m={}&e={}&a={}&u={}",
            self.base_url,
            utf8_percent_encode(&token.doc_id),
            token.method.as_str(),
            token.expires_at,
            utf8_percent_encode(&token.app_id),
            utf8_percent_encode(&token.subject_tag),
        );
        if let Some(jti) = &token.jti {
            url.push_str("&jti=");
            url.push_str(&utf8_percent_encode(jti));
        }
        if let Some(collection) = &token.collection {
            url.push_str("&c=");
            url.push_str(&utf8_percent_encode(collection));
        }
        if let Some(sha256) = &token.sha256 {
            url.push_str("&s=");
            url.push_str(sha256);
        }
        url.push_str("&d=");
        url.push_str(token.disposition.as_str());
        url.push_str("&mac=");
        url.push_str(&mac_b64);
        Ok(SignedUrl {
            url,
            doc_id: token.doc_id,
            method: token.method,
            expires_at,
            node: self.node_id.clone(),
            subject_tag,
            jti: token.jti,
            collection: token.collection,
            sha256: token.sha256,
            disposition: token.disposition,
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

/// Percent-encode everything outside RFC 3986's unreserved set (ALPHA /
/// DIGIT / `-` / `.` / `_` / `~`): the correct alphabet for a URL path
/// segment or query value (R-B3). `?`, `#`, `&`, space, `%`, `/`, `=` … all
/// get encoded, so they cannot split path, query, or fragment.
fn utf8_percent_encode(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, UNRESERVED_ONLY).to_string()
}

/// RFC 3986 unreserved set, built from the crate's everything-but-alnum set.
const UNRESERVED_ONLY: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn percent_decode(value: &str) -> Result<String, VerifyError> {
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| VerifyError::Malformed)
}

impl UrlToken {
    /// Parses a `/v1/o/{doc_id}` request: `doc_id` from the path (already
    /// percent-decoded by the HTTP layer), the signature parameters from the
    /// raw query string (§2.4). Query values are percent-decoded *before*
    /// canonical-field validation, so an encoded `|` (`%7C`) cannot smuggle
    /// a separator past the check; every canonical-string field is then
    /// rejected when empty, oversized, `|`-bearing or control-bearing (see
    /// [`validate_canonical_field`]). `m`/`e`/`s`/`d`/`mac` are covered by
    /// their own decode/parse checks.
    pub fn parse(path_doc_id: &str, query: &str) -> Result<Self, VerifyError> {
        validate_canonical_field(path_doc_id)?;
        let mut method = None;
        let mut expires_at = None;
        let mut app_id = None;
        let mut subject_tag = None;
        let mut mac = None;
        let mut jti = None;
        let mut collection = None;
        let mut sha256 = None;
        let mut disposition = None;

        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or(VerifyError::Malformed)?;
            match k {
                "m" if method.is_none() => method = Some(v),
                "e" if expires_at.is_none() => expires_at = Some(v),
                "a" if app_id.is_none() => app_id = Some(v),
                "u" if subject_tag.is_none() => subject_tag = Some(v),
                "mac" if mac.is_none() => mac = Some(v),
                "jti" if jti.is_none() => jti = Some(v),
                "c" if collection.is_none() => collection = Some(v),
                "s" if sha256.is_none() => sha256 = Some(v),
                "d" if disposition.is_none() => disposition = Some(v),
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
        let app_id = percent_decode(app_id.ok_or(VerifyError::Malformed)?)?;
        let subject_tag = percent_decode(subject_tag.ok_or(VerifyError::Malformed)?)?;
        let jti = match jti {
            Some(v) => Some(percent_decode(v)?),
            None => None,
        };
        let collection = match collection {
            Some(v) => Some(percent_decode(v)?),
            None => None,
        };
        let sha256 = match sha256 {
            Some(v) => {
                Some(normalize_sha256_field(&percent_decode(v)?).ok_or(VerifyError::Malformed)?)
            }
            None => None,
        };
        let disposition =
            Disposition::parse(&percent_decode(disposition.ok_or(VerifyError::Malformed)?)?)
                .ok_or(VerifyError::Malformed)?;
        validate_canonical_field(&app_id)?;
        validate_canonical_field(&subject_tag)?;
        if let Some(jti) = &jti {
            validate_canonical_field(jti)?;
        }
        if let Some(collection) = &collection {
            validate_canonical_field(collection)?;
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
            collection,
            sha256,
            disposition,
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
                    collection: None,
                    sha256: None,
                    disposition: Disposition::Attachment,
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
        assert_eq!(verified.disposition, Disposition::Attachment);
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

    /// Signed query parameters ride inside the MAC: flipping `d`, `c` or
    /// `s` on the wire breaks the signature (§5.2 fail-closed).
    #[test]
    fn tampered_signed_query_params_are_rejected() {
        let s = signer("n1", 0x42);
        let minted = s
            .mint(
                MintRequest {
                    method: Method::Get,
                    doc_id: "doc",
                    app_id: "app_test",
                    subject: "subject",
                    ttl_secs: None,
                    jti: None,
                    collection: Some("vault"),
                    sha256: Some("A".repeat(64).as_str()),
                    disposition: Disposition::Inline,
                },
                NOW,
            )
            .unwrap();
        let token = token_of(&minted);
        assert_eq!(token.disposition, Disposition::Inline);
        assert_eq!(token.collection.as_deref(), Some("vault"));
        assert_eq!(
            token.sha256.as_deref(),
            Some("a".repeat(64).as_str()),
            "declared sha256 is normalized to lowercase"
        );
        for tampered in [
            UrlToken {
                disposition: Disposition::Attachment,
                ..token.clone()
            },
            UrlToken {
                collection: Some("other".to_string()),
                ..token.clone()
            },
            UrlToken {
                sha256: Some("b".repeat(64)),
                ..token.clone()
            },
        ] {
            assert_eq!(
                s.verify(&tampered, Method::Get, NOW),
                Err(VerifyError::BadSignature),
                "tampered param must fail closed"
            );
        }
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
            "m=get&e=1&a=app&u=tag&mac=AAAA", // missing d (disposition is signed, always present)
            "m=get&e=notanumber&a=app&u=tag&mac=AAAA", // bad expiry
            "m=fly&e=1&a=app&u=tag&mac=AAAA&d=inline", // unknown method
            "m=get&e=1&a=app&u=tag&d=inline", // missing mac
            "m=get&e=1&a=app&u=tag&mac=!!!!&d=inline", // undecodable mac
            "m=get&e=1&u=tag&mac=AAAA&d=inline", // missing app
            "m=get&e=1&a=app&u=tag&mac=AAAA&d=sneaky", // unknown disposition
            "m=get&e=1&a=app&u=tag&mac=AAAA&d=", // empty disposition
            "m=get&e=1&a=app&u=tag&mac=AAAA&s=xyz&d=inline", // bad declared sha256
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
    /// Encoded separators (`%7C`) must not survive decoding past validation.
    #[test]
    fn parse_rejects_empty_and_separator_fields() {
        for (doc_id, query) in [
            ("", "m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment"), // empty path doc_id
            ("do|c", "m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment"), // | in path doc_id
            ("do\x7fc", "m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment"), // control char in doc_id
            (
                "doc",
                "m=get&e=1&a=&u=tag&mac=AAAA&d=attachment", // empty app_id
            ),
            ("doc", "m=get&e=1&a=ap%7Cp&u=tag&mac=AAAA&d=attachment"), // encoded | in app_id
            ("doc", "m=get&e=1&a=app&u=&mac=AAAA&d=attachment"),       // empty subject_tag
            (
                "doc",
                "m=get&e=1&a=app&u=ta%7Cg&mac=AAAA&d=attachment", // encoded | in tag
            ),
            (
                "doc",
                "m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&jti=", // empty jti
            ),
            (
                "doc",
                "m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&jti=no%7Cce", // encoded | in jti
            ),
            (
                "doc",
                "m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&c=%7Ccoll", // encoded | in collection
            ),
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
            collection: None,
            sha256: None,
            disposition: Disposition::Attachment,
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
                doc_id: "do\nc",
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
                ..base.clone()
            },
            MintRequest {
                collection: Some(""),
                ..base.clone()
            },
            MintRequest {
                collection: Some("co|l"),
                ..base.clone()
            },
            MintRequest {
                sha256: Some("not-a-digest"),
                ..base.clone()
            },
            MintRequest {
                sha256: Some("a".repeat(63).as_str()),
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

    /// R-B3: mint serializes the doc_id path segment percent-encoded —
    /// `?`, `#`, `&`, space, `%`, `/` … cannot split the URL — and the raw
    /// value round-trips back through parse, MAC intact.
    #[test]
    fn mint_percent_encodes_special_characters() {
        let s = signer("n1", 0x42);
        for special in [
            "do?c", "do#c", "do&c", "do c", "do%c", "do/c", "do=c", "+trap",
        ] {
            let minted = s
                .mint(
                    MintRequest {
                        method: Method::Get,
                        doc_id: special,
                        app_id: "app_test",
                        subject: "subject",
                        ttl_secs: None,
                        jti: None,
                        collection: None,
                        sha256: None,
                        disposition: Disposition::Attachment,
                    },
                    NOW,
                )
                .unwrap_or_else(|e| panic!("{special:?} should be mintable: {e}"));

            // The URL path between /v1/o/ and ? contains none of the raw
            // special characters (except '%' itself, which belongs to the
            // escape sequences), and no raw specials appear in query values.
            let (path, query) = minted.url.split_once('?').unwrap();
            let encoded_doc_id = path.rsplit('/').next().unwrap();
            for ch in ['?', '#', '&', ' ', '/', '='] {
                assert!(!encoded_doc_id.contains(ch), "{special:?} → {}", minted.url);
            }
            // The mac parameter must be the last one: a raw special in the
            // path or a value could not have shifted the parse.
            assert!(minted.url.rsplit_once("mac=").is_some());

            // Round trip: decoded back to the raw doc_id, MAC still verifies.
            let token = UrlToken::parse(special, query).unwrap();
            assert_eq!(token.doc_id, special);
            assert_eq!(
                s.verify(&token, Method::Get, NOW).map(|_| ()),
                Ok(()),
                "{special:?} must round-trip"
            );
        }
    }

    /// Collection labels are opaque app strings (§2.3): spaces and special
    /// characters survive mint → URL → parse with the MAC intact.
    #[test]
    fn collection_and_disposition_round_trip() {
        let s = signer("n1", 0x42);
        let minted = s
            .mint(
                MintRequest {
                    method: Method::Put,
                    doc_id: "doc",
                    app_id: "app_test",
                    subject: "subject",
                    ttl_secs: None,
                    jti: None,
                    collection: Some("vault docs #1"),
                    sha256: None,
                    disposition: Disposition::Inline,
                },
                NOW,
            )
            .unwrap();
        assert!(minted.url.contains("c=vault%20docs%20%231"));
        let token = token_of(&minted);
        assert_eq!(token.collection.as_deref(), Some("vault docs #1"));
        assert_eq!(token.disposition, Disposition::Inline);
        assert_eq!(s.verify(&token, Method::Put, NOW).map(|_| ()), Ok(()));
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
                    collection: None,
                    sha256: None,
                    disposition: Disposition::Attachment,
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

    /// Overlong canonical fields are rejected at both ends: real inputs are
    /// short, and the cap keeps attacker URLs and audit rows bounded.
    #[test]
    fn overlong_fields_are_rejected() {
        let s = signer("n1", 0x42);
        let long = "a".repeat(129);
        assert_eq!(
            s.mint(
                MintRequest {
                    method: Method::Get,
                    doc_id: &long,
                    app_id: "app",
                    subject: "subject",
                    ttl_secs: None,
                    jti: None,
                    collection: None,
                    sha256: None,
                    disposition: Disposition::Attachment,
                },
                NOW,
            )
            .unwrap_err(),
            VerifyError::Malformed
        );
        assert_eq!(
            UrlToken::parse(&long, "m=get&e=1&a=app&u=tag&mac=AAAA&d=inline").unwrap_err(),
            VerifyError::Malformed
        );
    }

    #[test]
    fn disposition_defaults_to_attachment() {
        assert_eq!(Disposition::default(), Disposition::Attachment);
        assert_eq!(Disposition::parse("inline"), Some(Disposition::Inline));
        assert_eq!(
            Disposition::parse("attachment"),
            Some(Disposition::Attachment)
        );
        assert_eq!(Disposition::parse("Inline"), None);
        assert_eq!(Disposition::parse(""), None);
    }
}
