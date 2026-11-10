//! Store-level unit tests for [`crate::manifest`] — split out of
//! manifest.rs (R3-B1): the module stays the single store API; the tests
//! live beside it as a sibling file with zero API churn. Synthetic data
//! only (§5.9).

use super::*;

pub(super) async fn temp_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("manifest").join("dokumenq.db");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let store = Store::open(&db, 2).await.unwrap();
    (dir, store)
}

#[tokio::test]
async fn migrations_create_design_tables_in_wal_mode() {
    let (_dir, store) = temp_store().await;
    let mode: String = sqlx::query("PRAGMA journal_mode")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("journal_mode");
    assert_eq!(mode, "wal");

    for table in [
        "documents",
        "object_refs",
        "app_credentials",
        "read_grants",
        "signed_url_nonce",
        "audit_log",
    ] {
        let n: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(table)
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
        assert_eq!(n, 1, "table {table} must exist");
    }
}

/// Migration 0003 (R6-B3): both GC sweep queries filter+sort on
/// `documents.deleted_at`; the partial index must exist so a sweep never
/// full-scans `documents` as soft-deleted rows accumulate between runs.
#[tokio::test]
async fn migration_0003_creates_the_deleted_at_partial_index() {
    let (_dir, store) = temp_store().await;
    let sql: Option<String> = sqlx::query(
        "SELECT sql FROM sqlite_master
         WHERE type = 'index' AND name = 'idx_documents_deleted_at'",
    )
    .fetch_one(&store.pool)
    .await
    .unwrap()
    .get("sql");
    let sql = sql.expect("idx_documents_deleted_at must exist");
    assert!(
        sql.contains("deleted_at") && sql.contains("WHERE deleted_at IS NOT NULL"),
        "the index must be the partial one on deleted_at, got: {sql}"
    );
}

#[tokio::test]
async fn readiness_probe_acquires_write_lock_without_mutating() {
    let (_dir, store) = temp_store().await;
    store.readiness().await.unwrap();
    assert_eq!(store.audit_action_count("anything").await.unwrap(), 0);
}

#[tokio::test]
async fn app_credential_round_trip_and_revocation() {
    let (_dir, store) = temp_store().await;
    store
        .insert_app_credential(crate::manifest::NewAppCredential {
            app_id: "app_a",
            secret_hash: "hash-a",
            allowed_origins_json: "[]",
            data_class: crate::manifest::DataClass::General,
            quota_bytes: None,
            quota_objects: None,
            max_upload_bytes: None,
            gc_grace_days: None,
            created_at: 1_000,
        })
        .await
        .unwrap();
    store
        .insert_app_credential(crate::manifest::NewAppCredential {
            app_id: "app_b",
            secret_hash: "hash-b",
            allowed_origins_json: "[]",
            data_class: crate::manifest::DataClass::General,
            quota_bytes: None,
            quota_objects: None,
            max_upload_bytes: None,
            gc_grace_days: None,
            created_at: 1_000,
        })
        .await
        .unwrap();

    let found = store
        .find_active_app_by_secret_hash("hash-a")
        .await
        .unwrap()
        .expect("active app");
    assert_eq!(found.app_id, "app_a");
    assert!(
        store
            .find_active_app_by_secret_hash("hash-x")
            .await
            .unwrap()
            .is_none()
    );

    // Revocation is a timestamp (§2.3); revoked credentials stop matching.
    sqlx::query("UPDATE app_credentials SET revoked_at = 2_000 WHERE app_id = 'app_a'")
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(
        store
            .find_active_app_by_secret_hash("hash-a")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn audit_is_append_only_and_counts() {
    let (_dir, store) = temp_store().await;
    store
        .audit(AuditEntry {
            node: "n1",
            app_id: Some("app_a"),
            subject_tag: Some("tag"),
            action: "authorize.mint",
            document_id: Some("doc1"),
            ip: Some("127.0.0.1"),
            result: "ok",
            detail: None,
            request_id: None,
        })
        .await
        .unwrap();
    store
        .audit(AuditEntry {
            node: "n1",
            action: "authorize.reject",
            result: "unauthorized",
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(store.audit_action_count("authorize.mint").await.unwrap(), 1);
    assert_eq!(
        store.audit_action_count("authorize.reject").await.unwrap(),
        1
    );
}

#[tokio::test]
async fn document_existence_is_app_scoped() {
    let (_dir, store) = temp_store().await;
    sqlx::query(
        "INSERT INTO documents (id, app_id, owner_subject, filename, mime, size, sha256, home_node, created_at)
         VALUES ('doc1', 'app_a', 'subject', 'f.txt', 'text/plain', 1, 'aa', 'n1', 1)",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    assert!(store.document_exists("app_a", "doc1").await.unwrap());
    // Foreign app: 404-equivalent, no existence leak (§2.3).
    assert!(!store.document_exists("app_b", "doc1").await.unwrap());
}

#[tokio::test]
async fn live_document_lookup_is_app_scoped_and_hides_deletions() {
    let (_dir, store) = temp_store().await;
    store
        .record_upload(
            NewDocument {
                id: "doc1",
                app_id: "app_a",
                collection: Some("vault"),
                owner_subject: "tag1",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "f.txt",
                mime: "text/plain",
                size: 3,
                sha256: &"a".repeat(64),
                home_node: "n1",
                created_at: 1_000,
            },
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "object.put",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();

    let meta = store
        .find_live_document("app_a", "doc1")
        .await
        .unwrap()
        .expect("live document");
    assert_eq!(meta.id, "doc1");
    assert_eq!(meta.mime, "text/plain");
    assert_eq!(meta.size, 3);
    assert_eq!(meta.sha256, "a".repeat(64));
    assert_eq!(meta.filename, "f.txt");

    // Foreign app → none (§2.3 no-existence-leak).
    assert!(
        store
            .find_live_document("app_b", "doc1")
            .await
            .unwrap()
            .is_none()
    );
    // Soft-deleted → none.
    sqlx::query("UPDATE documents SET deleted_at = 2_000 WHERE id = 'doc1'")
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(
        store
            .find_live_document("app_a", "doc1")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn record_upload_commits_documents_refs_and_audit_atomically() {
    let (_dir, store) = temp_store().await;
    let sha = "c".repeat(64);
    store
        .record_upload(
            NewDocument {
                id: "doc1",
                app_id: "app_a",
                collection: None,
                owner_subject: "tag1",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: 10,
                sha256: &sha,
                home_node: "n1",
                created_at: 1_000,
            },
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "object.put",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();

    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE sha256 = ?1")
        .bind(&sha)
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 1, "refcount by sha (§3.2)");
    assert_eq!(store.audit_action_count("object.put").await.unwrap(), 1);
    let owner: String = sqlx::query("SELECT owner_subject FROM documents WHERE id = 'doc1'")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("owner_subject");
    assert_eq!(owner, "tag1", "byte path records the subject_tag (§2.4)");
    let collection: Option<String> =
        sqlx::query("SELECT collection FROM documents WHERE id = 'doc1'")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .get("collection");
    assert_eq!(collection, None);
    assert!(
        store
            .find_document_any_state("doc1")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_document_any_state("doc2")
            .await
            .unwrap()
            .is_none()
    );
}

/// R2-A1: the documents PK is the authoritative replay guard — a second
/// record for the same doc_id (even after soft-delete) maps to the typed
/// [`StoreError::DuplicateDocument`], and the loser's partial writes roll
/// back so the winner's row stays untouched.
#[tokio::test]
async fn record_upload_maps_a_pk_collision_to_a_typed_duplicate() {
    let (_dir, store) = temp_store().await;
    let sha = "d".repeat(64);
    let doc = NewDocument {
        id: "doc1",
        app_id: "app_a",
        collection: None,
        owner_subject: "tag1",
        owner_subject_kind: SubjectKind::SubjectTag,
        filename: "f.bin",
        mime: "application/octet-stream",
        size: 4,
        sha256: &sha,
        home_node: "n1",
        created_at: 1_000,
    };
    store
        .record_upload(
            doc.clone(),
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "object.put",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();

    // The concurrent loser (fresh audit entry, different bytes path) hits
    // the PK: typed duplicate, not a query error.
    let err = store
        .record_upload(
            doc,
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag2"),
                action: "object.put",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::DuplicateDocument), "{err:?}");
    // Winner intact; loser wrote nothing.
    assert_eq!(store.audit_action_count("object.put").await.unwrap(), 1);
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 1);
    // The guard predicate mirrors the PK: soft-deleted ids stay taken.
    sqlx::query("UPDATE documents SET deleted_at = 2_000 WHERE id = 'doc1'")
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(
        store
            .find_document_any_state("doc1")
            .await
            .unwrap()
            .is_some(),
        "soft-deleted ids remain taken (R2-A1)"
    );
}

/// §5.5 fail-closed for the byte-PUT completion: if the audit INSERT
/// fails, the whole upload record rolls back — no unaudited manifest row.
#[tokio::test]
async fn record_upload_rolls_back_when_audit_fails() {
    let (_dir, store) = temp_store().await;
    sqlx::query("DROP TABLE audit_log")
        .execute(&store.pool)
        .await
        .unwrap();
    let err = store
        .record_upload(
            NewDocument {
                id: "doc1",
                app_id: "app_a",
                collection: None,
                owner_subject: "tag1",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: 1,
                sha256: &"a".repeat(64),
                home_node: "n1",
                created_at: 1_000,
            },
            AuditEntry::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Query(_)));
    let docs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM documents")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(docs, 0, "manifest row must roll back with the audit");
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 0, "object_refs row must roll back with the audit");
}

#[tokio::test]
async fn upload_cap_lookup_ignores_revocation() {
    let (_dir, store) = temp_store().await;
    sqlx::query(
        "INSERT INTO app_credentials (app_id, secret_hash, max_upload_bytes, created_at, revoked_at)
         VALUES ('app_a', 'hash', 4321, 1, 2)",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    // Revoked credential still answers the cap lookup: in-flight signed
    // PUTs must complete within TTL (§2.3 revocation stops authorize).
    assert_eq!(
        store.find_app_upload_cap("app_a").await.unwrap(),
        AppUploadCap::Row(Some(4321))
    );
    sqlx::query("UPDATE app_credentials SET max_upload_bytes = NULL WHERE app_id = 'app_a'")
        .execute(&store.pool)
        .await
        .unwrap();
    assert_eq!(
        store.find_app_upload_cap("app_a").await.unwrap(),
        AppUploadCap::Row(None),
        "no override → config default applies"
    );
    assert_eq!(
        store.find_app_upload_cap("app_z").await.unwrap(),
        AppUploadCap::Missing,
        "missing credential row is distinguishable from no override"
    );
}

/// Seeds a document through the sanctioned store path; `sha` must be
/// unique per doc unless a dedupe sibling is wanted. Seeds the byte-path
/// subject shape (subject_tag, §2.4) — the shape every pre-slice row has.
async fn seed(store: &Store, doc_id: &str, app_id: &str, subject: &str, created_at: i64) {
    seed_with(store, doc_id, app_id, subject, created_at, Some("vault")).await;
}

async fn seed_with(
    store: &Store,
    doc_id: &str,
    app_id: &str,
    subject: &str,
    created_at: i64,
    collection: Option<&str>,
) {
    seed_kind(
        store,
        doc_id,
        app_id,
        subject,
        SubjectKind::SubjectTag,
        created_at,
        collection,
    )
    .await;
}

/// Seeds with an explicit subject shape (R3-A1 write-time disambiguation).
async fn seed_kind(
    store: &Store,
    doc_id: &str,
    app_id: &str,
    subject: &str,
    kind: SubjectKind,
    created_at: i64,
    collection: Option<&str>,
) {
    store
        .record_upload(
            NewDocument {
                id: doc_id,
                app_id,
                collection,
                owner_subject: subject,
                owner_subject_kind: kind,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: 3,
                sha256: &format!("{:064x}", digest_for(doc_id)),
                home_node: "n1",
                created_at,
            },
            AuditEntry {
                node: "n1",
                app_id: Some(app_id),
                subject_tag: Some(subject),
                action: "object.put",
                document_id: Some(doc_id),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
}

/// Deterministic distinct digest per doc_id (tests only).
pub(super) fn digest_for(seed: &str) -> u64 {
    seed.bytes().fold(0xcbf29ce4u64, |acc, b| {
        (acc ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

#[tokio::test]
async fn list_documents_scopes_orders_and_paginates() {
    let (_dir, store) = temp_store().await;
    seed(&store, "doc3", "app_a", "tag1", 300).await;
    seed(&store, "doc1", "app_a", "tag1", 100).await;
    seed(&store, "doc4", "app_b", "tag1", 400).await;
    seed(&store, "doc2", "app_a", "tag1", 200).await;

    // Oldest first, app-scoped (§2.3), (created_at, id) keyset order.
    let page = store
        .list_documents("app_a", ListFilter::default(), 10)
        .await
        .unwrap();
    let ids: Vec<&str> = page.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["doc1", "doc2", "doc3"]);

    // Keyset pagination: strictly after (200, doc2).
    let page2 = store
        .list_documents(
            "app_a",
            ListFilter {
                after: Some((200, "doc2")),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    let ids2: Vec<&str> = page2.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids2, ["doc3"]);
    assert_eq!(page2[0].created_at, 300);
    assert_eq!(page2[0].owner_subject, "tag1", "full §3.2 record");

    // Limit is honored.
    let one = store
        .list_documents("app_a", ListFilter::default(), 1)
        .await
        .unwrap();
    assert_eq!(one.len(), 1);
}

#[tokio::test]
async fn list_documents_applies_collection_subject_and_since_filters() {
    let (_dir, store) = temp_store().await;
    seed(&store, "doc-vault", "app_a", "tag1", 100).await;
    seed_with(&store, "doc-other", "app_a", "tag1", 200, Some("notes")).await;
    seed_with(&store, "doc-late", "app_a", "tag2", 300, None).await;
    seed_with(&store, "doc-early", "app_a", "tag2", 50, None).await;

    let by_collection = store
        .list_documents(
            "app_a",
            ListFilter {
                collection: Some("notes"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        by_collection
            .iter()
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        ["doc-other"]
    );

    // §6 `subject` filter is kind-exact (R3-A1 write-time adjudication):
    // the caller supplies the app's subject (raw clause) and its derived
    // tag (subject_tag clause); each clause only matches rows stored in
    // THAT shape. The seeds are tag-kind (byte-path shape).
    let by_tag = store
        .list_documents(
            "app_a",
            ListFilter {
                subject_raw: Some("nobody-raw"),
                subject_tag: Some("tag2"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        by_tag.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["doc-early", "doc-late"],
        "tag-kind rows match the subject_tag clause"
    );

    // A raw-kind row stored under a value that equals a tag-kind value does
    // NOT alias it: each clause matches only its own kind.
    seed_kind(
        &store,
        "doc-raw",
        "app_a",
        "tag2",
        SubjectKind::Raw,
        400,
        None,
    )
    .await;
    let both_clauses = store
        .list_documents(
            "app_a",
            ListFilter {
                subject_raw: Some("tag2"),
                subject_tag: Some("tag2"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        both_clauses
            .iter()
            .map(|d| d.id.as_str())
            .collect::<Vec<_>>(),
        ["doc-early", "doc-late", "doc-raw"],
        "the raw-kind row matches via the raw clause, tag rows via the tag clause"
    );
    let raw_only = store
        .list_documents(
            "app_a",
            ListFilter {
                subject_raw: Some("tag2"),
                subject_tag: Some("never-issued-tag"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        raw_only.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["doc-raw"],
        "a raw subject mimicking a tag value never aliases tag-kind rows"
    );

    let no_subject_match = store
        .list_documents(
            "app_a",
            ListFilter {
                subject_raw: Some("whoever"),
                subject_tag: Some("whoever-tag"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert!(no_subject_match.is_empty());

    // §6 `since` is an inclusive lower bound on created_at.
    let since = store
        .list_documents(
            "app_a",
            ListFilter {
                since: Some(200),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        since.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["doc-other", "doc-late", "doc-raw"],
        "includes the raw-kind row seeded above (created_at 400)"
    );
}

#[tokio::test]
async fn list_documents_hides_soft_deleted_rows() {
    let (_dir, store) = temp_store().await;
    seed(&store, "doc1", "app_a", "tag1", 100).await;
    seed(&store, "doc2", "app_a", "tag1", 200).await;
    sqlx::query("UPDATE documents SET deleted_at = 250 WHERE id = 'doc1'")
        .execute(&store.pool)
        .await
        .unwrap();
    let page = store
        .list_documents("app_a", ListFilter::default(), 10)
        .await
        .unwrap();
    assert_eq!(
        page.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["doc2"]
    );
}

/// §6 DELETE: sets deleted_at, audit row in the same transaction; every
/// later lookup treats the document as nonexistent; object_refs rows
/// survive (refcount basis for GC, §3.2 — bytes stay reachable during
/// the §9 Q6 grace window); the doc_id stays taken (R2-A1).
#[tokio::test]
async fn soft_delete_hides_document_keeps_refs_and_audits() {
    let (_dir, store) = temp_store().await;
    seed(&store, "doc1", "app_a", "tag1", 100).await;

    let outcome = store
        .soft_delete_document(
            "app_a",
            "doc1",
            2_000,
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "document.delete",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome, SoftDeleteOutcome::Deleted { deleted_at: 2_000 });

    let deleted_at: Option<i64> = sqlx::query("SELECT deleted_at FROM documents WHERE id = 'doc1'")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("deleted_at");
    assert_eq!(deleted_at, Some(2_000));
    assert!(
        store
            .find_live_document("app_a", "doc1")
            .await
            .unwrap()
            .is_none(),
        "later GET/list treat the doc as nonexistent (§6)"
    );
    assert!(
        store
            .find_live_document_record("app_a", "doc1")
            .await
            .unwrap()
            .is_none(),
        "CRUD lookups hide soft-deleted rows"
    );
    // §6: audit row written in the same transaction.
    assert_eq!(
        store.audit_action_count("document.delete").await.unwrap(),
        1
    );
    // §3.2: refs survive soft delete — GC counts them; id stays taken.
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE document_id = 'doc1'")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 1, "object_refs rows survive soft delete (§3.2)");
    assert!(
        store
            .find_document_any_state("doc1")
            .await
            .unwrap()
            .is_some(),
        "id stays taken (R2-A1)"
    );

    // Already-deleted, foreign-app, and unknown ids are all NotFound —
    // nothing mutates, no success audit row.
    for (app, doc) in [("app_a", "doc1"), ("app_b", "doc1"), ("app_a", "nope")] {
        let outcome = store
            .soft_delete_document(
                app,
                doc,
                3_000,
                AuditEntry {
                    node: "n1",
                    app_id: Some(app),
                    subject_tag: None,
                    action: "document.delete",
                    document_id: Some(doc),
                    ip: Some("127.0.0.1"),
                    result: "ok",
                    detail: None,
                    request_id: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(outcome, SoftDeleteOutcome::NotFound, "{app}/{doc}");
    }
    assert_eq!(
        store.audit_action_count("document.delete").await.unwrap(),
        1,
        "no new success rows for operations that did not happen"
    );
    let deleted_at: Option<i64> = sqlx::query("SELECT deleted_at FROM documents WHERE id = 'doc1'")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("deleted_at");
    assert_eq!(deleted_at, Some(2_000), "first delete timestamp wins");
}

/// §6 fail-closed: a failed audit INSERT rolls the delete back — the
/// document stays live, no unaudited removal.
#[tokio::test]
async fn soft_delete_rolls_back_when_audit_fails() {
    let (_dir, store) = temp_store().await;
    seed(&store, "doc1", "app_a", "tag1", 100).await;
    sqlx::query("DROP TABLE audit_log")
        .execute(&store.pool)
        .await
        .unwrap();

    let err = store
        .soft_delete_document(
            "app_a",
            "doc1",
            2_000,
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "document.delete",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Query(_)));

    let deleted_at: Option<i64> = sqlx::query("SELECT deleted_at FROM documents WHERE id = 'doc1'")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("deleted_at");
    assert_eq!(deleted_at, None, "the delete must roll back with the audit");
}

/// Dedupe interlock (§3.2): a soft-deleted document's object must stay
/// referenced while a live sibling shares the same sha256.
#[tokio::test]
async fn soft_delete_keeps_shared_object_referenced() {
    let (_dir, store) = temp_store().await;
    let sha = "e".repeat(64);
    for (doc, app) in [("doc1", "app_a"), ("doc2", "app_a")] {
        store
            .record_upload(
                NewDocument {
                    id: doc,
                    app_id: app,
                    collection: None,
                    owner_subject: "tag1",
                    owner_subject_kind: SubjectKind::SubjectTag,
                    filename: "f.bin",
                    mime: "application/octet-stream",
                    size: 3,
                    sha256: &sha,
                    home_node: "n1",
                    created_at: 1_000,
                },
                AuditEntry {
                    node: "n1",
                    app_id: Some(app),
                    subject_tag: Some("tag1"),
                    action: "object.put",
                    document_id: Some(doc),
                    ip: Some("127.0.0.1"),
                    result: "ok",
                    detail: None,
                    request_id: None,
                },
            )
            .await
            .unwrap();
    }
    store
        .soft_delete_document(
            "app_a",
            "doc1",
            2_000,
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: None,
                action: "document.delete",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    let refs: i64 = sqlx::query("SELECT COUNT(*) AS n FROM object_refs WHERE sha256 = ?1")
        .bind(&sha)
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(refs, 2, "refs count live AND soft-deleted documents");
    assert!(
        store
            .find_live_document("app_a", "doc2")
            .await
            .unwrap()
            .is_some(),
        "the live sibling still resolves"
    );
}

// --- GC sweep store layer (§3.2 refcounted GC, §9 Q6 grace window) ---

async fn seed_gc_document(store: &Store, id: &str, sha: &str) {
    store
        .record_upload(
            NewDocument {
                id,
                app_id: "app_a",
                collection: None,
                owner_subject: "tag1",
                owner_subject_kind: SubjectKind::SubjectTag,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: 1,
                sha256: sha,
                home_node: "n1",
                created_at: 1_000,
            },
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "object.put",
                document_id: Some(id),
                ip: None,
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
}

async fn count_rows(store: &Store, table: &str, doc_id: &str) -> i64 {
    // Table and column names in these tests are compile-time literals, never
    // input; the documents table keys on `id`, the child tables on
    // `document_id`.
    let column = if table == "documents" {
        "id"
    } else {
        "document_id"
    };
    let sql = format!("SELECT COUNT(*) AS n FROM {table} WHERE {column} = ?1");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(doc_id)
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test]
async fn list_expired_soft_deleted_orders_filters_and_bounds() {
    let (_dir, store) = temp_store().await;
    seed_gc_document(&store, "doc_live", &"a".repeat(64)).await;
    seed_gc_document(&store, "doc_fresh", &"b".repeat(64)).await;
    seed_gc_document(&store, "doc_old1", &"c".repeat(64)).await;
    seed_gc_document(&store, "doc_old2", &"d".repeat(64)).await;
    seed_gc_document(&store, "doc_old3", &"e".repeat(64)).await;
    let now = 10_000;
    store
        .soft_delete_document(
            "app_a",
            "doc_fresh",
            now - 100, // inside the 30-day grace window
            AuditEntry {
                node: "n1",
                action: "document.delete",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for (id, age) in [("doc_old1", 40), ("doc_old2", 31), ("doc_old3", 35)] {
        store
            .soft_delete_document(
                "app_a",
                id,
                now - age * 86_400,
                AuditEntry {
                    node: "n1",
                    action: "document.delete",
                    result: "ok",
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    let cutoff = now - 30 * 86_400;
    let expired = store
        .list_expired_soft_deleted(cutoff, now, 100)
        .await
        .unwrap();
    let ids: Vec<&str> = expired.iter().map(|c| c.id.as_str()).collect();
    // Oldest deletion first, deterministic within a timestamp; live and
    // within-grace rows never appear.
    assert_eq!(ids, ["doc_old1", "doc_old3", "doc_old2"]);
    assert!(expired.iter().all(|c| c.deleted_at <= cutoff));
    assert_eq!(expired[0].app_id, "app_a");
    assert_eq!(expired[0].subject_kind, "subject_tag");

    // The bound truncates deterministically; count reports the remainder.
    let page = store
        .list_expired_soft_deleted(cutoff, now, 2)
        .await
        .unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(
        store.count_expired_soft_deleted(cutoff, now).await.unwrap(),
        3
    );
}

#[tokio::test]
async fn collect_document_hard_deletes_children_and_row_with_its_audit_row() {
    let (_dir, store) = temp_store().await;
    seed_gc_document(&store, "doc1", &"a".repeat(64)).await;
    sqlx::query(
        "INSERT INTO read_grants (document_id, grantee_subject_tag, permission, expires_at)
         VALUES ('doc1', 'tag_g', 'read', NULL)",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    store
        .soft_delete_document(
            "app_a",
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "document.delete",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let collected = store
        .collect_document(
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("tag1"),
                action: "gc.document.collect",
                document_id: Some("doc1"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    assert!(collected);
    // Children and the row itself are gone; the audit row the §6 DELETE
    // transaction wrote survives (rows outlive documents, §3.2 no-FK), and
    // the collection's own row is in the log.
    assert_eq!(count_rows(&store, "object_refs", "doc1").await, 0);
    assert_eq!(count_rows(&store, "read_grants", "doc1").await, 0);
    assert_eq!(count_rows(&store, "documents", "doc1").await, 0);
    assert_eq!(
        store.audit_action_count("document.delete").await.unwrap(),
        1
    );
    assert_eq!(
        store
            .audit_action_count("gc.document.collect")
            .await
            .unwrap(),
        1
    );
}

/// The live-document immunity invariant: `collect_document` never touches a
/// row whose `deleted_at` is NULL, whatever the caller claims.
#[tokio::test]
async fn collect_document_refuses_live_documents() {
    let (_dir, store) = temp_store().await;
    seed_gc_document(&store, "doc1", &"a".repeat(64)).await;

    let collected = store
        .collect_document(
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!collected);
    assert_eq!(count_rows(&store, "documents", "doc1").await, 1);
    assert_eq!(count_rows(&store, "object_refs", "doc1").await, 1);
    assert_eq!(
        store
            .audit_action_count("gc.document.collect")
            .await
            .unwrap(),
        0,
        "nothing happened, nothing audited"
    );
}

/// The §9 Q6 window immunity (R6-A5, defense-in-depth): the grace cutoff is
/// bound into the store method itself, so even a caller holding a stale
/// candidate list cannot hard-delete a row whose `deleted_at` is still
/// inside its window — the store refuses, nothing mutates, nothing audits.
#[tokio::test]
async fn collect_document_refuses_rows_inside_the_grace_window() {
    let (_dir, store) = temp_store().await;
    seed_gc_document(&store, "doc1", &"a".repeat(64)).await;
    store
        .soft_delete_document(
            "app_a",
            "doc1",
            5_000, // deleted_at
            AuditEntry {
                node: "n1",
                action: "document.delete",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // A stale candidate list claims the row is past the window by claiming
    // cutoff = 4_999; the row's own deleted_at (5_000) says otherwise.
    let collected = store
        .collect_document(
            "doc1",
            4_999,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        !collected,
        "inside-window rows are immune at the store layer"
    );
    assert_eq!(count_rows(&store, "documents", "doc1").await, 1);
    assert_eq!(count_rows(&store, "object_refs", "doc1").await, 1);
    assert_eq!(
        store
            .audit_action_count("gc.document.collect")
            .await
            .unwrap(),
        0,
        "nothing happened, nothing audited"
    );

    // The same row collects once the sweep's cutoff passes it (boundary
    // inclusive, matching list_expired_soft_deleted's `deleted_at <= ?1`).
    let collected = store
        .collect_document(
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(collected);
    assert_eq!(count_rows(&store, "documents", "doc1").await, 0);
}

#[tokio::test]
async fn collect_document_returns_false_for_unknown_documents() {
    let (_dir, store) = temp_store().await;
    let collected = store
        .collect_document(
            "ghost",
            5_000,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!collected);
}

/// §3.2 refcount gate: a sha stays referenced while ANY object_refs row OR
/// documents row carries it (a purge that fired while any referencing row
/// survived would create refs-without-bytes — the byte path's hard-500
/// direction).
#[tokio::test]
async fn sha_is_referenced_unions_refs_and_documents() {
    let (_dir, store) = temp_store().await;
    let sha = "a".repeat(64);
    seed_gc_document(&store, "doc1", &sha).await;
    seed_gc_document(&store, "doc2", &sha).await;
    assert!(store.sha_is_referenced(&sha).await.unwrap());

    store
        .soft_delete_document(
            "app_a",
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "document.delete",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        store.sha_is_referenced(&sha).await.unwrap(),
        "soft-deleted documents keep their ref"
    );

    store
        .collect_document(
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(store.sha_is_referenced(&sha).await.unwrap(), "doc2 remains");

    // Defensive union: a documents row without its refs row (a past-state
    // inconsistency) still protects the bytes.
    sqlx::query("DELETE FROM object_refs WHERE document_id = 'doc2'")
        .execute(&store.pool)
        .await
        .unwrap();
    assert!(store.sha_is_referenced(&sha).await.unwrap());

    // Only when the last referencing row — of either table — is gone is the
    // object purgeable.
    store
        .soft_delete_document(
            "app_a",
            "doc2",
            5_000,
            AuditEntry {
                node: "n1",
                action: "document.delete",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    store
        .collect_document(
            "doc2",
            5_000,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!store.sha_is_referenced(&sha).await.unwrap());
}

/// The purge candidate filter: listed shas minus every sha referenced by
/// object_refs OR documents. The output order is contractual (R6-B2): sorted
/// by sha regardless of the input's storage-walk order, so the purge pass's
/// truncation bounds cut deterministically.
#[tokio::test]
async fn unreferenced_objects_anti_joins_both_reference_tables() {
    let (_dir, store) = temp_store().await;
    seed_gc_document(&store, "doc1", &"a".repeat(64)).await;
    // Deliberately NOT sorted: the anti-join, not the caller, pins the order.
    let listed_refs = ["c".repeat(64), "a".repeat(64), "b".repeat(64)];
    let unreferenced = store.unreferenced_objects(&listed_refs).await.unwrap();
    assert_eq!(unreferenced, ["b".repeat(64), "c".repeat(64)]);

    // After collection the collected sha joins the candidates.
    store
        .soft_delete_document(
            "app_a",
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "document.delete",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    store
        .collect_document(
            "doc1",
            5_000,
            AuditEntry {
                node: "n1",
                action: "gc.document.collect",
                result: "ok",
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let unreferenced = store.unreferenced_objects(&listed_refs).await.unwrap();
    assert_eq!(
        unreferenced,
        ["a".repeat(64), "b".repeat(64), "c".repeat(64)]
    );

    // Empty listing → empty result, no temp table churn.
    assert!(store.unreferenced_objects(&[]).await.unwrap().is_empty());
}
