//! App-token documents CRUD (DESIGN.md §2.3, §3.2, §5.5, §6): list, get
//! metadata, and soft-delete. Its own HTTP subdomain (the
//! [`crate::byte_endpoints`] precedent): it shares
//! [`crate::http::AppState`], the shared audit helpers, and the uniform
//! no-existence-leak 404 — nothing else, so `http.rs` stays thin.
//!
//! Visibility model (§2.3, §6): requests authenticate with the app bearer
//! secret ([`crate::app_auth::authenticate_app`]); every query is scoped by
//! the authenticated `app_id`, so a foreign app's document is
//! indistinguishable from a missing one — unknown, foreign, and
//! soft-deleted documents all answer [`crate::error::uniform_not_found`]
//! (§6: soft delete makes every later GET/list treat the document as
//! nonexistent; never a distinct "was deleted" body). The typed 401 for a
//! missing bearer happens before any lookup and leaks nothing.
//!
//! Soft delete (§6, §9 Q6): DELETE sets `deleted_at` and writes its audit
//! row in the same transaction (§6: "audit row written in the same
//! transaction"); the doc_id stays taken (a replayed signed-PUT URL is
//! still a typed 409, R2-A1) and `object_refs` rows survive — refcounted
//! GC (§3.2) drops refs only at hard-delete time, after the grace window.
//!
//! Audit (§5.5): get and delete are fail-closed on their audit rows (the
//! disclosure/removal must not happen unaudited — the mint/byte-GET rule);
//! the list row is best-effort (§6 marks only DELETE same-transaction; a
//! lost enumeration row must not 503 the endpoint). Rows carry the
//! subject_tag, never a raw subject.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app_auth::authenticate_app;
use crate::audit::{audit, audit_best_effort};
use crate::canonical::valid_canonical_field;
use crate::error::{ApiError, uniform_404, uniform_not_found};
use crate::http::AppState;
use crate::manifest::{DocumentRecord, ListFilter, SoftDeleteOutcome};
use crate::signing::{Signer, is_subject_tag};
use crate::util;

/// Cursor payload: base64url(JSON) keyset position (created_at, id). Opaque
/// to the client; the query stays app-scoped, so a cursor shared across
/// apps leaks nothing (§2.3).
#[derive(Serialize, Deserialize)]
struct CursorState {
    c: i64,
    i: String,
}

/// List query parameters (§6): filters `collection`, `subject`, `since`,
/// plus `limit` and the opaque `cursor`. `prefix` (§6, marked optional)
/// is deferred until a consumer needs it.
#[derive(Debug, Deserialize)]
struct ListParams {
    collection: Option<String>,
    subject: Option<String>,
    since: Option<i64>,
    limit: Option<i64>,
    cursor: Option<String>,
}

const DEFAULT_PAGE_LIMIT: i64 = 50;
const MAX_PAGE_LIMIT: i64 = 200;
/// Sanity bound for the encoded cursor parameter itself.
const CURSOR_PARAM_MAX: usize = 512;

/// The documents-CRUD subtree: mounted at `/v1/documents` by the §6 router.
/// Scoped fallbacks cover every non-routed shape (wrong method, extra
/// segments, trailing slash) with the uniform 404, so the surface never
/// becomes a route-or-document oracle (R2-A3 style).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_documents).fallback(uniform_404))
        .route(
            "/{doc_id}",
            get(get_document)
                .delete(delete_document)
                .fallback(uniform_404),
        )
        .fallback(uniform_404)
}

/// `GET /v1/documents/{id}` (§6): metadata — sha256, size, mime,
/// timestamps, home_node. 404 across apps (§2.3).
async fn get_document(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(doc_id): Path<String>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    let credential = match authenticate_app(&state, &headers).await {
        Ok(c) => c,
        Err(e) => {
            reject_row(
                &state,
                None,
                "document.get.reject",
                Some(&doc_id),
                &ip,
                e.rejection_result(),
            )
            .await;
            return Err(e);
        }
    };

    let record = match state
        .store
        .find_live_document_record(&credential.app_id, &doc_id)
        .await?
    {
        Some(record) => record,
        None => {
            reject_row(
                &state,
                Some(&credential.app_id),
                "document.get.reject",
                Some(&doc_id),
                &ip,
                "not_found",
            )
            .await;
            return Ok(uniform_not_found());
        }
    };

    // §5.5 fail-closed: the disclosure event must be audited before the
    // metadata leaves the node (the byte-GET rule). The row carries the
    // document's subject_tag (A1 pattern), never the raw subject.
    let subject_tag = audit_subject_tag(&state.signer, &record.owner_subject);
    if let Err(e) = audit(
        &state,
        Some(&credential.app_id),
        Some(&subject_tag),
        "document.get",
        Some(&record.id),
        Some(&ip),
        "ok",
    )
    .await
    {
        tracing::warn!(error = %e, "metadata GET audit write failed; failing closed (§5.5)");
        return Err(ApiError::Unavailable("service temporarily unavailable"));
    }

    Ok((StatusCode::OK, Json(document_json(&record))).into_response())
}

/// `GET /v1/documents` (§6): cursor-paginated list with `collection`,
/// `subject`, and `since` filters. Audited best-effort (§6 marks only
/// DELETE same-transaction; a lost enumeration row must not fail the
/// response).
async fn list_documents(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    query: Result<Query<ListParams>, QueryRejection>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    let credential = match authenticate_app(&state, &headers).await {
        Ok(c) => c,
        Err(e) => {
            reject_row(
                &state,
                None,
                "document.list.reject",
                None,
                &ip,
                e.rejection_result(),
            )
            .await;
            return Err(e);
        }
    };

    let params = match query {
        Ok(Query(params)) => params,
        Err(_) => {
            return Err(bad_list_request(
                &state,
                &credential.app_id,
                &ip,
                "invalid query parameters",
            )
            .await);
        }
    };
    // Trim before validating/matching (R3-B3): authorize trims `collection`
    // before storing (http.rs), so the same value with surrounding
    // whitespace must find the same documents instead of silently matching
    // nothing.
    let collection = match params.collection.as_deref().map(str::trim) {
        None => None,
        Some(c) if valid_canonical_field(c) => Some(c),
        Some(_) => {
            return Err(bad_list_request(
                &state,
                &credential.app_id,
                &ip,
                "collection is not acceptable",
            )
            .await);
        }
    };
    let subject = match params.subject.as_deref() {
        None => None,
        Some(s) if !s.trim().is_empty() => Some(s),
        Some(_) => {
            return Err(
                bad_list_request(&state, &credential.app_id, &ip, "subject is required").await,
            );
        }
    };
    if let Some(since) = params.since
        && since < 0
    {
        return Err(bad_list_request(
            &state,
            &credential.app_id,
            &ip,
            "since must be a unix timestamp",
        )
        .await);
    }
    let limit = match params.limit {
        None => DEFAULT_PAGE_LIMIT,
        Some(limit) if (1..=MAX_PAGE_LIMIT).contains(&limit) => limit,
        Some(_) => {
            return Err(bad_list_request(
                &state,
                &credential.app_id,
                &ip,
                "limit must be between 1 and 200",
            )
            .await);
        }
    };
    // Keyset position: decoded before the query; a malformed cursor is a
    // bad request, never a silent page restart.
    let after = match params.cursor.as_deref() {
        None => None,
        Some(raw) => match decode_cursor(raw) {
            Some(after) => Some(after),
            None => {
                return Err(
                    bad_list_request(&state, &credential.app_id, &ip, "invalid cursor").await,
                );
            }
        },
    };

    // §6 `subject` filter matches the stored owner_subject in either shape
    // it can take: the raw subject and its derived subject_tag (see
    // ListFilter). The tag is computed server-side from the app-supplied
    // subject — the app never sees or computes tags.
    let subject_tag = subject.map(|s| state.signer.subject_tag(s));
    let filter = ListFilter {
        collection,
        subject_raw: subject,
        subject_tag: subject_tag.as_deref(),
        since: params.since,
        after: after.as_ref().map(|(c, i)| (*c, i.as_str())),
    };

    // One extra row decides whether another page exists.
    let page_limit = usize::try_from(limit).expect("limit is bounded by MAX_PAGE_LIMIT");
    let mut page = state
        .store
        .list_documents(&credential.app_id, filter, limit + 1)
        .await?;
    let has_more = page.len() > page_limit;
    page.truncate(page_limit);
    let next_cursor = if has_more {
        Some(encode_cursor(page.last().expect("non-empty page")))
    } else {
        None
    };

    audit_best_effort(
        &state,
        Some(&credential.app_id),
        subject_tag.as_deref(),
        "document.list",
        None,
        Some(&ip),
        "ok",
    )
    .await;

    let documents: Vec<serde_json::Value> = page.iter().map(document_json).collect();
    Ok((
        StatusCode::OK,
        Json(json!({ "documents": documents, "next_cursor": next_cursor })),
    )
        .into_response())
}

/// `DELETE /v1/documents/{id}` (§6): soft delete. Sets `deleted_at`; the
/// §5.5 audit row commits in the same transaction (§6); the doc_id stays
/// taken (typed 409 on signed-PUT replay, R2-A1); object refs survive for
/// refcounted GC (§3.2). Unknown, foreign, and already-deleted documents
/// all answer the uniform 404 (§2.3 — no existence oracle).
async fn delete_document(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(doc_id): Path<String>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    let credential = match authenticate_app(&state, &headers).await {
        Ok(c) => c,
        Err(e) => {
            reject_row(
                &state,
                None,
                "document.delete.reject",
                Some(&doc_id),
                &ip,
                e.rejection_result(),
            )
            .await;
            return Err(e);
        }
    };

    // The record supplies the audit row's subject_tag (A1 pattern). A doc
    // that vanishes between this lookup and the UPDATE lands in the
    // NotFound arm — the same uniform 404 either way.
    let record = match state
        .store
        .find_live_document_record(&credential.app_id, &doc_id)
        .await?
    {
        Some(record) => record,
        None => {
            reject_row(
                &state,
                Some(&credential.app_id),
                "document.delete.reject",
                Some(&doc_id),
                &ip,
                "not_found",
            )
            .await;
            return Ok(uniform_not_found());
        }
    };
    let subject_tag = audit_subject_tag(&state.signer, &record.owner_subject);
    let deleted_at = util::unix_now();
    let outcome = state
        .store
        .soft_delete_document(
            &credential.app_id,
            &record.id,
            deleted_at,
            crate::manifest::AuditEntry {
                node: &state.config.node_id,
                app_id: Some(&credential.app_id),
                subject_tag: Some(&subject_tag),
                action: "document.delete",
                document_id: Some(&record.id),
                ip: Some(&ip),
                result: "ok",
            },
        )
        .await?;

    match outcome {
        SoftDeleteOutcome::Deleted { deleted_at } => Ok((
            StatusCode::OK,
            Json(json!({ "id": record.id, "deleted_at": deleted_at })),
        )
            .into_response()),
        SoftDeleteOutcome::NotFound => {
            reject_row(
                &state,
                Some(&credential.app_id),
                "document.delete.reject",
                Some(&doc_id),
                &ip,
                "not_found",
            )
            .await;
            Ok(uniform_not_found())
        }
    }
}

/// Writes the best-effort reject row and returns the 400 for a rejected
/// list query (§5.5): the outcome is fixed, the row records the failed
/// validation.
async fn bad_list_request(
    state: &AppState,
    app_id: &str,
    ip: &str,
    message: &'static str,
) -> ApiError {
    reject_row(
        state,
        Some(app_id),
        "document.list.reject",
        None,
        ip,
        "bad_request",
    )
    .await;
    ApiError::BadRequest(message.into())
}

/// Best-effort reject row for a CRUD rejection (§5.5): the outcome is
/// already fixed (fail-closed), so a lost row is a warn, never a changed
/// response. `doc_id` is attacker-controlled on the unauthenticated paths,
/// so it passes through [`util::audit_bounded`].
async fn reject_row(
    state: &AppState,
    app_id: Option<&str>,
    action: &'static str,
    doc_id: Option<&str>,
    ip: &str,
    result: &str,
) {
    audit_best_effort(
        state,
        app_id,
        None,
        action,
        doc_id.and_then(util::audit_bounded),
        Some(ip),
        result,
    )
    .await;
}

/// §5.5 audit rows correlate by subject_tag, never the raw subject (the A1
/// pattern). Byte-path documents store the tag itself in `owner_subject`
/// (§2.4 keeps raw subjects out of signed URLs); app-token upload paths
/// (§6 `PUT /v1/documents`, a later slice) will store the raw opaque
/// subject (§3.2). Either shape maps to the tag here, so no CRUD audit row
/// ever carries a raw subject. The shape check is the signer's own
/// ([`crate::signing::is_subject_tag`], lowercase-only — R3-A1): an
/// uppercase tag-shaped raw subject is derived, never copied verbatim.
fn audit_subject_tag(signer: &Signer, owner_subject: &str) -> String {
    if is_subject_tag(owner_subject) {
        owner_subject.to_string()
    } else {
        signer.subject_tag(owner_subject)
    }
}

/// §6 metadata body: sha256, size, mime, timestamps, home_node — plus the
/// id/collection/filename context the app needs to correlate. The raw
/// `owner_subject` deliberately stays out of API responses; the app owns
/// that value and filters by it instead (§2.3).
fn document_json(record: &DocumentRecord) -> serde_json::Value {
    json!({
        "id": record.id,
        "collection": record.collection,
        "filename": record.filename,
        "mime": record.mime,
        "size": record.size,
        "sha256": record.sha256,
        "home_node": record.home_node,
        "created_at": record.created_at,
    })
}

fn encode_cursor(record: &DocumentRecord) -> String {
    let state = CursorState {
        c: record.created_at,
        i: record.id.clone(),
    };
    // serde_json over (i64, String) cannot fail.
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&state).expect("cursor serializes"))
}

/// Decodes and bounds the client-supplied cursor: it only ever becomes a
/// keyset bind, and the id must satisfy the shared canonical-field policy
/// (§5.2) — the same bound every other canonical field carries (R3-B2), so
/// an oversized or crafted value cannot bloat queries. Returns the
/// `(created_at, id)` position.
fn decode_cursor(raw: &str) -> Option<(i64, String)> {
    if raw.is_empty() || raw.len() > CURSOR_PARAM_MAX {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    let state: CursorState = serde_json::from_slice(&bytes).ok()?;
    valid_canonical_field(&state.i).then_some((state.c, state.i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips_the_keyset_position() {
        let record = DocumentRecord {
            id: "01JDOC".into(),
            app_id: "app_x".into(),
            collection: None,
            owner_subject: "tag".into(),
            filename: "f.txt".into(),
            mime: "text/plain".into(),
            size: 1,
            sha256: "aa".into(),
            home_node: "n1".into(),
            created_at: 1_700_000_000,
        };
        let encoded = encode_cursor(&record);
        assert_eq!(
            decode_cursor(&encoded),
            Some((1_700_000_000, "01JDOC".into()))
        );
    }

    #[test]
    fn malformed_cursors_are_rejected() {
        assert_eq!(decode_cursor(""), None, "empty");
        assert_eq!(decode_cursor("!!!not-base64"), None);
        assert_eq!(decode_cursor(&URL_SAFE_NO_PAD.encode(b"not json")), None);
        // Valid JSON, wrong shape.
        let wrong = URL_SAFE_NO_PAD.encode(br#"{"c":"x","i":1}"#);
        assert_eq!(decode_cursor(&wrong), None);
        // Bound-sanitized id.
        let bad_id = URL_SAFE_NO_PAD.encode(br#"{"c":1,"i":"with|pipe"}"#);
        assert_eq!(decode_cursor(&bad_id), None);
        let long = URL_SAFE_NO_PAD.encode(format!(r#"{{"c":1,"i":"{}"}}"#, "a".repeat(129)));
        assert_eq!(decode_cursor(&long), None, "overlong id");
        // Overlong parameter.
        assert_eq!(decode_cursor(&format!("a{}", "a".repeat(600))), None);
    }

    /// The tag-derivation guard: tag-shaped owner values pass through, raw
    /// subjects are HMAC-derived (§5.5 — never raw in audit rows).
    #[test]
    fn audit_subject_tag_accepts_both_record_shapes() {
        let signer = Signer::new(
            crate::signing::SigningKey::from_bytes(vec![0x5E; 32]).unwrap(),
            "n1".into(),
            "https://dokumenq.ahaqqu.com".into(),
            crate::signing::TTL_MAX_HARD_CAP_SECS,
        );
        let tag = signer.subject_tag("household:1");
        // Byte-path shape: the stored value IS the tag — used verbatim.
        assert_eq!(audit_subject_tag(&signer, &tag), tag);
        // App-token shape: the raw subject is derived, never copied.
        assert_eq!(audit_subject_tag(&signer, "household:1"), tag);
        assert_ne!(audit_subject_tag(&signer, "household:1"), "household:1");
        // R3-A1: uppercase hex matches the signer's LENGTH but not its
        // case — treated as a raw subject and derived, never stored
        // verbatim in an audit row.
        let uppercase = "ABCDEF0123456789";
        assert_eq!(
            audit_subject_tag(&signer, uppercase),
            signer.subject_tag(uppercase)
        );
        assert_ne!(audit_subject_tag(&signer, uppercase), uppercase);
    }
}
