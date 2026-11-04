//! App-token authentication (DESIGN.md §2.3, §6). App-token endpoints
//! (authorize, documents CRUD) resolve the `Authorization: Bearer <app
//! secret>` to its credential via SHA-256 hash lookup — the plaintext
//! secret never leaves this function, lookups go by hash, and revoked
//! credentials never authenticate.
//!
//! Shared by the HTTP subdomains. Unlike the byte path's
//! [`crate::byte_endpoints::VerifiedByteToken`] extractor, app-token
//! authentication has no uniform-response requirement: its rejection is a
//! typed 401, which happens before any document lookup and therefore leaks
//! nothing about document existence (§2.3).

use axum::http::HeaderMap;

use crate::error::ApiError;
use crate::http::AppState;
use crate::manifest::AppCredential;
use crate::util;

/// Resolves the app credential from the bearer secret (§6: Authorization:
/// Bearer <app secret>). Unknown or revoked → 401 (§2.3).
pub(crate) async fn authenticate_app(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AppCredential, ApiError> {
    let token = bearer(headers).ok_or(ApiError::Unauthorized("missing app token"))?;
    let secret_hash = util::sha256_hex(token.as_bytes());
    state
        .store
        .find_active_app_by_secret_hash(&secret_hash)
        .await?
        .ok_or(ApiError::Unauthorized("invalid app token"))
}

/// Extracts the bearer token value from an Authorization header (§6).
/// Shared by app-token authentication and the admin-token gate.
pub(crate) fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}
