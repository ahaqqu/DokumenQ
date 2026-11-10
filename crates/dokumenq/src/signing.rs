//! Signed-URL minting and verification (DESIGN.md §2.4, §5.2).
//!
//! `mac = HMAC-SHA256(epoch_signing_secret, canonical string of
//! kid|node|doc_id|method|expiry|app|subject_tag[|jti][|collection][|sha256][|size][|mime]|disposition)`,
//! carried in
//! `https://<node>/v1/o/<doc_id>?k=<kid>&m=get|put&e=<unix>&a=<app>&u=<subject_tag>[&jti=…][&c=…][&s=…][&z=<size>][&t=<mime>]&d=inline|attachment&mac=<b64url>`.
//!
//! The §2.4 amendment-1 canonical string (§9.1.2) leads with `kid` — the
//! signing-key epoch — and carries the upload descriptor (`z` size, `t`
//! mime) so what `/v1/authorize` declared is ENFORCED at signed-PUT
//! completion, not re-declared by the browser (§2.6: "the descriptor can no
//! longer be widened by the browser"). `d` (disposition), `c` (collection
//! label) and `s` (declared sha256) ride inside the MAC for the same
//! reason. Verification accepts the current epoch and the previous one
//! while both are configured (§5.12: rotation is a deploy step, not a flag
//! day — the operator retires the previous key file after one TTL window).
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
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::NON_ALPHANUMERIC;
use serde::Deserialize;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::canonical::{normalize_sha256_field, validate_canonical_field};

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

/// Per-node HMAC signing key for one epoch, loaded from its root-owned
/// 0600 file (§5.2, §5.9, §5.12) and zeroized on drop. Never logged, never
/// serialized — the Debug impl is redacted on purpose. The `kid` (§2.4) is
/// derived from the key material (first 8 hex of its SHA-256), so rotation
/// (new key file) changes the epoch id with no extra configuration, and a
/// URL's `kid` always identifies exactly one key.
#[derive(Clone)]
pub struct SigningKey {
    bytes: Zeroizing<Vec<u8>>,
    kid: String,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

impl SigningKey {
    pub fn from_file(path: &std::path::Path) -> Result<Self, crate::config::SecretsError> {
        Self::from_file_with(path, |p, e| {
            crate::config::SecretsError::SigningSecretRead(p, e)
        })
    }

    /// Loads a key file mapping read failures onto a caller-chosen error
    /// variant (the previous-epoch and subject-tag files have their own
    /// §7.3 variable names to report).
    pub fn from_file_with(
        path: &std::path::Path,
        map_read: impl Fn(String, String) -> crate::config::SecretsError,
    ) -> Result<Self, crate::config::SecretsError> {
        // §5.9 fail-closed: regular-file + owner-only assertions precede the
        // read (the same contract the admin token enforces).
        let map_read = &map_read;
        crate::config::assert_secret_file(path, map_read)?;
        let bytes =
            std::fs::read(path).map_err(|e| map_read(path.display().to_string(), e.to_string()))?;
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
        let kid = crate::util::sha256_hex(&bytes)[..8].to_string();
        Ok(Self {
            bytes: Zeroizing::new(bytes),
            kid,
        })
    }

    /// The §2.4 key-epoch id (`k=` on the wire) — derived from the key
    /// material, so one kid names exactly one key.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    fn expose(&self) -> &[u8] {
        &self.bytes
    }
}

const MIN_KEY_BYTES: usize = 32;

/// The node's signing context: the current-epoch key, the optional
/// previous-epoch key (accepted while configured — §5.12 rotation), the
/// purpose-separated subject-tag key, the node identity, the public base
/// URL, and the TTL cap.
#[derive(Clone)]
pub struct Signer {
    key: SigningKey,
    previous: Option<SigningKey>,
    subject_tag_key: SigningKey,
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
    /// §2.4 amendment-1 upload descriptor: the byte length the signed PUT
    /// must deliver exactly (`z=` on the wire). Required for PUT mints,
    /// absent for GETs.
    pub size: Option<u64>,
    /// §2.4 amendment-1 upload descriptor: the canonical declared mime the
    /// sniff is verified against (`t=` on the wire). Required for PUT
    /// mints, absent for GETs.
    pub mime: Option<&'a str>,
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
    pub kid: String,
    pub subject_tag: String,
    pub jti: Option<String>,
    pub collection: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub mime: Option<String>,
    pub disposition: Disposition,
}

/// A parsed signed-URL token. `doc_id` comes from the request path
/// (`/v1/o/{doc_id}`); the rest from the query string (§2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlToken {
    pub kid: String,
    pub method: Method,
    pub doc_id: String,
    pub expires_at: i64,
    pub app_id: String,
    pub subject_tag: String,
    pub jti: Option<String>,
    pub collection: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub mime: Option<String>,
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

/// Maps the shared canonical-field policy ([`crate::canonical`]) onto the
/// signing vocabulary: every policy violation is a malformed token (§5.2
/// fail-closed), indistinguishable from any other malformed input.
fn canonical_field(value: &str) -> Result<(), VerifyError> {
    validate_canonical_field(value).map_err(|_| VerifyError::Malformed)
}

impl Signer {
    /// Builds the signing context. `previous` is the retired-epoch key,
    /// accepted for verification while the operator keeps it configured
    /// (§5.12: retire it after one TTL window past rotation). The
    /// subject-tag key is purpose-separated (§5.12) so audit identity
    /// survives signing-key rotation.
    pub fn new(
        key: SigningKey,
        previous: Option<SigningKey>,
        subject_tag_key: SigningKey,
        node_id: String,
        base_url: String,
        ttl_max: u64,
    ) -> Self {
        Self {
            key,
            previous,
            subject_tag_key,
            node_id,
            base_url,
            ttl_max: ttl_max.clamp(1, TTL_MAX_HARD_CAP_SECS),
        }
    }

    fn mac_bytes(&self, canonical: &[u8]) -> [u8; 32] {
        self.mac_bytes_with(&self.key, canonical)
    }

    /// Truncated HMAC of the subject (§2.4): lets audit correlate activity
    /// without putting raw user identifiers into URLs or logs. Keyed by the
    /// PURPOSE-SEPARATED subject-tag key (§5.12 — not the signing key, so
    /// signing-key rotation does not rewrite audit identity), domain-
    /// separated, truncated to 64 bits.
    pub fn subject_tag(&self, subject: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(self.subject_tag_key.expose())
            .expect("HMAC accepts any key length");
        mac.update(b"subject-tag:");
        mac.update(subject.as_bytes());
        hex::encode(mac.finalize().into_bytes())[..16].to_string()
    }

    /// The §2.4 canonical string:
    /// `kid|node|doc_id|method|expiry|app_id|subject_tag[|jti][|collection][|sha256][|size][|mime]|disposition`.
    /// Optional fields are present exactly when their query parameter is,
    /// and every parameter is covered by the MAC, so adding, removing or
    /// reordering anything invalidates the signature.
    fn canonical(&self, token: &UrlToken) -> Vec<u8> {
        let mut s = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            token.kid,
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
        if let Some(size) = token.size {
            s.push('|');
            s.push_str(&size.to_string());
        }
        if let Some(mime) = &token.mime {
            s.push('|');
            s.push_str(mime);
        }
        s.push('|');
        s.push_str(token.disposition.as_str());
        s.into_bytes()
    }

    /// Mints a signed URL. `doc_id` is app-supplied (a GET target, or the
    /// client-bound key of a PUT intent — issue #23 OQ-3(i)) or a fresh
    /// ULID minted at authorize time (§4.1). Fails closed on
    /// fields that could not survive a parse round trip (see
    /// [`crate::canonical::validate_canonical_field`]); `subject` needs no
    /// such check — it enters the canonical string only as the HMAC-derived
    /// hex tag.
    ///
    /// URL serialization is encoding-safe (R-B3): the doc_id path segment
    /// and every query value are percent-encoded (unreserved-only alphabet),
    /// so special characters cannot split path, query, or fragment — the
    /// canonical string itself stays raw and validated.
    pub fn mint(&self, req: MintRequest<'_>, now_unix: i64) -> Result<SignedUrl, VerifyError> {
        canonical_field(req.doc_id)?;
        canonical_field(req.app_id)?;
        if let Some(jti) = req.jti {
            canonical_field(jti)?;
        }
        if let Some(collection) = req.collection {
            canonical_field(collection)?;
        }
        let sha256 = req
            .sha256
            .map(|s| normalize_sha256_field(s).ok_or(VerifyError::Malformed))
            .transpose()?;
        // §2.4 amendment-1: the upload descriptor is MANDATORY on PUT mints
        // (authorize validates the values; this is the structural backstop),
        // and a GET mint carries neither field — the descriptor exists to be
        // enforced against a body, which a GET never has.
        let (size, mime) = match req.method {
            Method::Put => {
                let size = req.size.ok_or(VerifyError::Malformed)?;
                let mime = req.mime.ok_or(VerifyError::Malformed)?;
                canonical_field(mime)?;
                (Some(size), Some(mime.to_string()))
            }
            Method::Get => {
                if req.size.is_some() || req.mime.is_some() {
                    return Err(VerifyError::Malformed);
                }
                (None, None)
            }
        };
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_TTL_SECS)
            .clamp(1, self.ttl_max);
        let expires_at = now_unix.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
        let subject_tag = self.subject_tag(req.subject);
        let token = UrlToken {
            kid: self.key.kid().to_string(),
            method: req.method,
            doc_id: req.doc_id.to_string(),
            expires_at,
            app_id: req.app_id.to_string(),
            subject_tag: subject_tag.clone(),
            jti: req.jti.map(ToOwned::to_owned),
            collection: req.collection.map(ToOwned::to_owned),
            sha256,
            size,
            mime,
            disposition: req.disposition,
            mac: Vec::new(),
        };
        let mac_b64 = URL_SAFE_NO_PAD.encode(self.mac_bytes(&self.canonical(&token)));
        let mut url = format!(
            "{}/v1/o/{}?k={}&m={}&e={}&a={}&u={}",
            self.base_url,
            utf8_percent_encode(&token.doc_id),
            token.kid,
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
        if let Some(size) = token.size {
            url.push_str("&z=");
            url.push_str(&size.to_string());
        }
        if let Some(mime) = &token.mime {
            url.push_str("&t=");
            url.push_str(&utf8_percent_encode(mime));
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
            kid: token.kid,
            subject_tag,
            jti: token.jti,
            collection: token.collection,
            sha256: token.sha256,
            size: token.size,
            mime: token.mime,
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
        // §5.2/§5.12: the URL's `kid` names the epoch — only the current and
        // the configured previous key can verify. An unknown kid is exactly
        // as fatal as a bad MAC (fail closed, uniform response).
        let epoch_key: &SigningKey = if token.kid == self.key.kid() {
            &self.key
        } else if let Some(prev) = self.previous.as_ref().filter(|p| token.kid == p.kid()) {
            prev
        } else {
            return Err(VerifyError::BadSignature);
        };
        if token.mac.len() != 32 {
            return Err(VerifyError::BadSignature);
        }
        let expected_mac = self.mac_bytes_with(epoch_key, &self.canonical(token));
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

    fn mac_bytes_with(&self, key: &SigningKey, canonical: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(key.expose()).expect("HMAC accepts any key length");
        mac.update(canonical);
        mac.finalize().into_bytes().into()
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
    /// [`crate::canonical::validate_canonical_field`]).
    /// `m`/`e`/`s`/`z`/`t`/`d`/`mac` are covered by their own decode/parse
    /// checks; `k` (the epoch id) must be a canonical field and must name a
    /// configured key at verify time (§5.12). The parameter set is CLOSED:
    /// unknown and duplicate keys are rejected as malformed (§2.4 — only
    /// value tampering used to be covered by the MAC; shape tampering is
    /// now rejected too).
    pub fn parse(path_doc_id: &str, query: &str) -> Result<Self, VerifyError> {
        canonical_field(path_doc_id)?;
        let mut kid = None;
        let mut method = None;
        let mut expires_at = None;
        let mut app_id = None;
        let mut subject_tag = None;
        let mut mac = None;
        let mut jti = None;
        let mut collection = None;
        let mut sha256 = None;
        let mut size = None;
        let mut mime = None;
        let mut disposition = None;

        // §2.4: the parameter set is closed and unique — a URL carrying an
        // UNKNOWN or DUPLICATE key is rejected as malformed, so adding,
        // removing or repeating a parameter invalidates the signature (not
        // just value tampering; the MAC already covers every value).
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or(VerifyError::Malformed)?;
            let slot = match k {
                "k" => &mut kid,
                "m" => &mut method,
                "e" => &mut expires_at,
                "a" => &mut app_id,
                "u" => &mut subject_tag,
                "mac" => &mut mac,
                "jti" => &mut jti,
                "c" => &mut collection,
                "s" => &mut sha256,
                "z" => &mut size,
                "t" => &mut mime,
                "d" => &mut disposition,
                _ => return Err(VerifyError::Malformed),
            };
            if slot.replace(v).is_some() {
                return Err(VerifyError::Malformed);
            }
        }

        let kid = kid.ok_or(VerifyError::Malformed)?;
        canonical_field(kid)?;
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
        // §2.4 amendment-1 descriptor: `z` is decimal digits only; `t` is a
        // bounded canonical field (the MAC covers both, so these checks are
        // malformed-input hygiene, not trust decisions).
        let size = match size {
            Some(v) => Some(v.parse::<u64>().map_err(|_| VerifyError::Malformed)?),
            None => None,
        };
        let mime = match mime {
            Some(v) => {
                let decoded = percent_decode(v)?;
                canonical_field(&decoded)?;
                Some(decoded)
            }
            None => None,
        };
        canonical_field(&app_id)?;
        canonical_field(&subject_tag)?;
        if let Some(jti) = &jti {
            canonical_field(jti)?;
        }
        if let Some(collection) = &collection {
            canonical_field(collection)?;
        }
        let mac_b64 = mac.ok_or(VerifyError::Malformed)?;
        let mac = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| VerifyError::Malformed)?;

        Ok(Self {
            kid: kid.to_string(),
            method,
            doc_id: path_doc_id.to_string(),
            expires_at,
            app_id,
            subject_tag,
            jti,
            collection,
            sha256,
            size,
            mime,
            disposition,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(vec![byte; 32]).unwrap()
    }

    fn signer(node: &str, key_byte: u8) -> Signer {
        Signer::new(
            key(key_byte),
            None,
            key(key_byte),
            node.to_string(),
            "https://dokumenq.ahaqqu.com".to_string(),
            TTL_MAX_HARD_CAP_SECS,
        )
    }

    const NOW: i64 = 1_800_000_000;
    const DOC: &str = "01JEXAMPLEDOCID0000000000";

    fn mint(signer: &Signer, method: Method, ttl: Option<u64>) -> SignedUrl {
        signer
            .mint(mint_req(method, ttl, None, None, None, None), NOW)
            .expect("mintable")
    }

    /// A parametrized mint request; `size`/`mime` ride only on PUT mints.
    fn mint_req<'a>(
        method: Method,
        ttl: Option<u64>,
        collection: Option<&'a str>,
        sha256: Option<&'a str>,
        size: Option<u64>,
        mime: Option<&'a str>,
    ) -> MintRequest<'a> {
        MintRequest {
            method,
            doc_id: DOC,
            app_id: "app_test",
            subject: "household:1",
            ttl_secs: ttl,
            jti: None,
            collection,
            sha256,
            size,
            mime,
            disposition: Disposition::Attachment,
        }
    }

    fn token_of(minted: &SignedUrl) -> UrlToken {
        let (path, query) = minted.url.split_once('?').expect("query string");
        let doc_id = path.rsplit('/').next().expect("path doc id");
        UrlToken::parse(doc_id, query).expect("parseable token")
    }

    #[test]
    fn kid_is_derived_from_key_material() {
        let k = key(0x42);
        let expected = crate::util::sha256_hex(&[0x42; 32])[..8].to_string();
        assert_eq!(k.kid(), expected);
        // A different key is a different epoch (rotation changes the kid).
        assert_ne!(k.kid(), key(0x43).kid());
    }

    #[test]
    fn minted_url_round_trips_through_verification() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        assert!(
            minted.url.starts_with(&format!(
                "https://dokumenq.ahaqqu.com/v1/o/{DOC}?k={}&m=get&e=",
                s.key.kid()
            )),
            "the kid names the signing epoch: {}",
            minted.url
        );
        assert_eq!(minted.kid, s.key.kid());
        assert_eq!(
            minted.expires_at - NOW,
            i64::try_from(DEFAULT_TTL_SECS).unwrap()
        );

        let token = token_of(&minted);
        let verified = s.verify(&token, Method::Get, NOW + 10).unwrap();
        assert_eq!(verified.doc_id, DOC);
        assert_eq!(verified.app_id, "app_test");
        assert_eq!(verified.method, Method::Get);
        assert_eq!(verified.disposition, Disposition::Attachment);
    }

    /// §2.4 amendment-1: the descriptor rides the URL and survives the
    /// round trip.
    #[test]
    fn put_mint_carries_the_signed_descriptor() {
        let s = signer("n1", 0x42);
        let minted = s
            .mint(
                mint_req(
                    Method::Put,
                    None,
                    None,
                    None,
                    Some(1234),
                    Some("image/jpeg"),
                ),
                NOW,
            )
            .unwrap();
        assert!(minted.url.contains("&z=1234"));
        assert!(minted.url.contains("&t=image%2Fjpeg"));
        assert_eq!(minted.size, Some(1234));
        assert_eq!(minted.mime.as_deref(), Some("image/jpeg"));
        let token = token_of(&minted);
        assert_eq!(token.size, Some(1234));
        assert_eq!(token.mime.as_deref(), Some("image/jpeg"));
        assert_eq!(s.verify(&token, Method::Put, NOW).map(|_| ()), Ok(()));
        // Flipping either descriptor field without re-signing fails closed.
        let widened = UrlToken {
            size: Some(999_999),
            ..token.clone()
        };
        let resniffed = UrlToken {
            mime: Some("image/png".to_string()),
            ..token.clone()
        };
        assert_eq!(
            s.verify(&widened, Method::Put, NOW),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            s.verify(&resniffed, Method::Put, NOW),
            Err(VerifyError::BadSignature)
        );
    }

    /// A PUT mint without the full descriptor is refused structurally, and
    /// a GET mint cannot carry descriptor fields (they are PUT-only).
    #[test]
    fn descriptor_presence_is_enforced_by_method() {
        let s = signer("n1", 0x42);
        assert_eq!(
            s.mint(mint_req(Method::Put, None, None, None, None, None), NOW)
                .unwrap_err(),
            VerifyError::Malformed
        );
        assert_eq!(
            s.mint(mint_req(Method::Put, None, None, None, Some(1), None), NOW)
                .unwrap_err(),
            VerifyError::Malformed
        );
        assert_eq!(
            s.mint(mint_req(Method::Get, None, None, None, Some(1), None), NOW)
                .unwrap_err(),
            VerifyError::Malformed
        );
        assert_eq!(
            s.mint(
                mint_req(Method::Get, None, None, None, None, Some("text/plain")),
                NOW
            )
            .unwrap_err(),
            VerifyError::Malformed
        );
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
    fn tampered_kid_is_rejected() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        let mut token = token_of(&minted);
        token.kid = "deadbeef".to_string();
        assert_eq!(
            s.verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature),
            "the kid is part of the canonical string"
        );
    }

    /// §5.2: an unknown epoch is exactly as fatal as a bad MAC.
    #[test]
    fn unknown_kid_fails_closed() {
        let s = signer("n1", 0x42);
        let minted = mint(&s, Method::Get, None);
        let mut token = token_of(&minted);
        token.kid = key(0x99).kid().to_string(); // plausible-looking, unconfigured
        assert_eq!(
            s.verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
    }

    /// §5.12: rotation = new current key + the old one as `previous`;
    /// URLs minted pre-rotation keep working while the previous key is
    /// configured, and a fresh-epoch URL verifies under the same signer.
    #[test]
    fn previous_epoch_is_accepted_while_configured() {
        let old_key = key(0x42);
        let new_key = key(0x43);
        let old_signer = Signer::new(
            old_key.clone(),
            None,
            old_key.clone(),
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            TTL_MAX_HARD_CAP_SECS,
        );
        let minted = mint(&old_signer, Method::Get, None);
        let token = token_of(&minted);

        // Post-rotation signer: new current, old as previous.
        let rotated = Signer::new(
            new_key.clone(),
            Some(old_key.clone()),
            old_key,
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            TTL_MAX_HARD_CAP_SECS,
        );
        assert_eq!(rotated.verify(&token, Method::Get, NOW).map(|_| ()), Ok(()));

        // New mints use the NEW epoch and still verify.
        let fresh = rotated
            .mint(mint_req(Method::Get, None, None, None, None, None), NOW)
            .unwrap();
        assert_eq!(fresh.kid, new_key.kid());
        assert_eq!(
            rotated
                .verify(&token_of(&fresh), Method::Get, NOW)
                .map(|_| ()),
            Ok(())
        );

        // Retire the previous key after the TTL window: old URLs die (fail
        // closed), which is the documented rotation end state.
        let retired = Signer::new(
            new_key,
            None,
            SigningKey::from_bytes(vec![0x44; 32]).unwrap(),
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            TTL_MAX_HARD_CAP_SECS,
        );
        assert_eq!(
            retired.verify(&token, Method::Get, NOW),
            Err(VerifyError::BadSignature)
        );
    }

    /// §5.12: the subject-tag key is purpose-separated — signing-key
    /// rotation does not rewrite audit identity while the tag key stands.
    #[test]
    fn subject_tags_survive_signing_key_rotation() {
        let tag_key = key(0x77);
        let before = Signer::new(
            key(0x42),
            None,
            tag_key.clone(),
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            TTL_MAX_HARD_CAP_SECS,
        );
        let after = Signer::new(
            key(0x43),
            None,
            tag_key,
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            TTL_MAX_HARD_CAP_SECS,
        );
        assert_eq!(
            before.subject_tag("household:1"),
            after.subject_tag("household:1")
        );
    }

    /// Signed query parameters ride inside the MAC: flipping `d`, `c`, `s`,
    /// `z` or `t` on the wire breaks the signature (§5.2 fail-closed).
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
                    size: None,
                    mime: None,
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
        let minted = s
            .mint(
                mint_req(Method::Put, None, None, None, Some(5), Some("text/plain")),
                NOW,
            )
            .unwrap();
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
        let k = key(0x42);
        let kid = k.kid();
        for bad in [
            "m=get&e=1&a=app&u=tag&mac=AAAA&d=inline", // missing k (the epoch is signed, always present)
            "m=get&e=1&a=app&u=tag&mac=AAAA&d=inline&k=", // empty kid
            &format!("m=get&e=notanumber&a=app&u=tag&mac=AAAA&d=inline&k={kid}"), // bad expiry
            &format!("m=fly&e=1&a=app&u=tag&mac=AAAA&d=inline&k={kid}"), // unknown method
            &format!("m=get&e=1&a=app&u=tag&d=inline&k={kid}"), // missing mac
            &format!("m=get&e=1&a=app&u=tag&mac=!!!!&d=inline&k={kid}"), // undecodable mac
            &format!("m=get&e=1&u=tag&mac=AAAA&d=inline&k={kid}"), // missing app
            &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=sneaky&k={kid}"), // unknown disposition
            &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=&k={kid}"), // empty disposition
            &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=inline&k={kid}&s=xyz"), // bad declared sha256
            &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=inline&k={kid}&z=12x"), // non-numeric size
            // §2.4 closed parameter set: shape tampering is malformed too.
            &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=inline&k={kid}&junk=1"), // unknown key
            &format!("m=get&m=put&e=1&a=app&u=tag&mac=AAAA&d=inline&k={kid}"),  // duplicate key
            &format!("m=get&e=1&e=2&a=app&u=tag&mac=AAAA&d=inline&k={kid}"),    // duplicate expiry
            &format!("k={kid}&k={kid}&m=get&e=1&a=app&u=tag&mac=AAAA&d=inline"), // duplicated kid
            &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=inline&k={kid}&mac=BBBB"), // duplicate mac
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
        let k = key(0x42);
        let kid = k.kid();
        for (doc_id, query) in [
            (
                "",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}"),
            ), // empty path doc_id
            (
                "do|c",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}"),
            ), // | in doc_id
            (
                "do\x7fc",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}"),
            ), // control char in doc_id
            (
                "doc",
                &format!("m=get&e=1&a=&u=tag&mac=AAAA&d=attachment&k={kid}"),
            ), // empty app_id
            (
                "doc",
                &format!("m=get&e=1&a=ap%7Cp&u=tag&mac=AAAA&d=attachment&k={kid}"),
            ), // encoded | in app_id
            (
                "doc",
                &format!("m=get&e=1&a=app&u=&mac=AAAA&d=attachment&k={kid}"),
            ), // empty subject_tag
            (
                "doc",
                &format!("m=get&e=1&a=app&u=ta%7Cg&mac=AAAA&d=attachment&k={kid}"),
            ), // encoded | in tag
            (
                "doc",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}&jti="),
            ), // empty jti
            (
                "doc",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}&jti=no%7Cce"),
            ), // encoded | in jti
            (
                "doc",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}&c=%7Ccoll"),
            ), // encoded | in collection
            (
                "doc",
                &format!("m=get&e=1&a=app&u=tag&mac=AAAA&d=attachment&k={kid}&t=do%7Cc"),
            ), // encoded | in mime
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
            size: None,
            mime: None,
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
                ..base.clone()
            },
            MintRequest {
                mime: Some("co|l"),
                ..base.clone()
            },
            MintRequest {
                mime: Some(""),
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
                        size: None,
                        mime: None,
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
                    size: Some(9),
                    mime: Some("image/png"),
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
                    size: None,
                    mime: None,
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
                    size: None,
                    mime: None,
                    disposition: Disposition::Attachment,
                },
                NOW,
            )
            .unwrap_err(),
            VerifyError::Malformed
        );
        assert_eq!(
            UrlToken::parse(&long, "m=get&e=1&a=app&u=tag&mac=AAAA&d=inline&k=k").unwrap_err(),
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
