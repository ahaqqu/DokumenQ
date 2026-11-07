//! HTTP error mapping (DESIGN.md §2.2): fail closed, leak nothing. Internal
//! details go to the structured log; clients get a short message.

use axum::Json;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::manifest::StoreError;
use crate::storage::ObjectError;

/// `Retry-After` response header (RFC 9110 §10.2.3), set on 429s (§5.7).
const RETRY_AFTER: HeaderName = HeaderName::from_static("retry-after");

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(&'static str),
    NotFound(&'static str),
    /// §5.3: declared mime not on the allowlist, or content that does not
    /// match the declaration — reject (415), never override.
    UnsupportedMediaType(&'static str),
    /// Signed-PUT replay: the doc_id already names a live document.
    Conflict(&'static str),
    PayloadTooLarge(&'static str),
    /// §5.7: a rate limit was exceeded. Carries the Retry-After hint in
    /// seconds (≥ 1). Rate-limited requests are NOT audited (R2-A4: bounded
    /// audit is the point of the limiter) — this variant exists so the 429
    /// is typed and response-shaped like every other rejection.
    TooManyRequests(u64),
    Unavailable(&'static str),
    Internal(String),
}

impl ApiError {
    fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The stable machine-readable `code` (DESIGN.md §6: "code is stable
    /// contract, message is human-only"). Mapped by clients from status
    /// AND code; never parsed as prose.
    fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::Unauthorized(_) => "unauthorized",
            Self::NotFound(_) => "not_found",
            Self::UnsupportedMediaType(_) => "unsupported_media_type",
            Self::Conflict(_) => "document_exists",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::TooManyRequests(_) => "rate_limited",
            Self::Unavailable(_) => "service_unavailable",
            // Never reflect internal details to the client (§2.2).
            Self::Internal(_) => "internal_error",
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::BadRequest(m) => m,
            Self::Unauthorized(m)
            | Self::NotFound(m)
            | Self::UnsupportedMediaType(m)
            | Self::Conflict(m)
            | Self::PayloadTooLarge(m)
            | Self::Unavailable(m) => m,
            Self::TooManyRequests(_) => "rate limit exceeded",
            // Never reflect internal details to the client (§2.2).
            Self::Internal(_) => "internal error",
        }
    }

    /// Coarse result label for audit rows on rejected requests (§5.5).
    /// NOTE: no caller writes a row for [`Self::TooManyRequests`] — the
    /// label exists to keep the mapping total.
    pub fn rejection_result(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::Unauthorized(_) => "unauthorized",
            Self::NotFound(_) => "not_found",
            Self::UnsupportedMediaType(_) => "unsupported_media_type",
            Self::Conflict(_) => "conflict",
            Self::PayloadTooLarge(_) => "too_large",
            Self::TooManyRequests(_) => "rate_limited",
            Self::Unavailable(_) => "unavailable",
            Self::Internal(_) => "error",
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<ObjectError> for ApiError {
    fn from(e: ObjectError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(detail) = &self {
            tracing::error!(detail, "internal error");
        }
        // §6 typed envelope: `{ "error": { "code": …, "message": … } }` —
        // the code is the stable contract, the message is human-only.
        let mut response = (
            self.status(),
            Json(json!({ "error": { "code": self.code(), "message": self.message() } })),
        )
            .into_response();
        if let Self::TooManyRequests(retry_after) = &self
            && let Ok(value) = HeaderValue::from_str(&retry_after.to_string())
        {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
        response
    }
}

/// The one response every no-existence-leak gate rejection must produce
/// (R-A2 of issue #5): unknown, foreign-app, and soft-deleted documents all
/// map to this exact body — on the signed-URL byte path and on the
/// app-token documents CRUD alike (§2.3: a foreign app's object is
/// indistinguishable from a missing one; §6: soft delete makes every later
/// GET/list treat the document as nonexistent). Never a distinct "was
/// deleted" body: the endpoints must not become a document-existence
/// oracle. Distinguishing result labels go to the audit log only (§5.5).
pub fn uniform_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": {
            "code": "not_found",
            "message": "document not found"
        } })),
    )
        .into_response()
}

/// Handler form of [`uniform_not_found`] for route and method fallbacks
/// (R2-A3): every non-routed shape under a gated subtree answers the same
/// body, so a route miss is indistinguishable from a gated rejection.
pub async fn uniform_404() -> Response {
    uniform_not_found()
}
