//! Store-level tests for the `subject_kind` write-time disambiguation
//! (R3-A1 adjudication; migration 0002) — split out of manifest_tests.rs
//! (R5-B1, the same `#[cfg(test)] #[path]` pattern). Synthetic data only
//! (§5.9).

use super::tests::{digest_for, temp_store};
use super::*;

// ---------------------------------------------------------------------------
// subject_kind (R3-A1 write-time disambiguation, migration 0002)
// ---------------------------------------------------------------------------

/// Fresh databases: the writer records the kind it declared — the byte path
/// (SubjectTag) and the app-token upload (Raw) are distinguishable from the
/// moment they land.
#[tokio::test]
async fn record_upload_writes_the_declared_subject_kind() {
    let (_dir, store) = temp_store().await;
    for (doc_id, subject, kind) in [
        ("doc-byte", "0123456789abcdef", SubjectKind::SubjectTag),
        ("doc-app", "0123456789abcdef", SubjectKind::Raw),
    ] {
        store
            .record_upload(
                NewDocument {
                    id: doc_id,
                    app_id: "app_a",
                    collection: None,
                    owner_subject: subject,
                    owner_subject_kind: kind,
                    filename: "f.bin",
                    mime: "application/octet-stream",
                    size: 3,
                    sha256: &format!("{:064x}", digest_for(doc_id)),
                    home_node: "n1",
                    created_at: 1,
                },
                AuditEntry {
                    node: "n1",
                    app_id: Some("app_a"),
                    subject_tag: Some("whatever"),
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
    let kinds: Vec<(String, String)> =
        sqlx::query_as("SELECT id, subject_kind FROM documents ORDER BY id")
            .fetch_all(&store.pool)
            .await
            .unwrap();
    assert_eq!(
        kinds,
        [
            ("doc-app".to_string(), "raw".to_string()),
            ("doc-byte".to_string(), "subject_tag".to_string()),
        ],
        "identical owner_subject values, distinct stored kinds"
    );
}

/// The 0002 upgrade path on an EXISTING (0001-era) database: every row
/// written before the column existed was written by the signed-URL byte
/// path, which only ever had the subject_tag (§2.4) — the migration's
/// constant DEFAULT encodes exactly that backfill, and the upgraded row
/// keeps matching tag filters (never raw filters).
#[tokio::test]
async fn migration_0002_backfills_subject_tag_kind_on_existing_databases() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("manifest").join("dokumenq.db");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();

    // Apply ONLY migration 0001 (the pre-upgrade schema), with the ledger
    // row sqlx itself would have written — a subset Migrator carrying just
    // the first embedded migration.
    let full = sqlx::migrate!();
    // sqlx 0.9: the Migrator literal gained sqlx.toml knobs (create_schemas,
    // table_name) and the public `migrations` field is gone. Build the subset
    // through the constructor instead — the defaults are exactly the old
    // literal's values (locking on, ignore_missing off, one transaction/sql).
    let first: Vec<sqlx::migrate::Migration> = full.iter().take(1).cloned().collect();
    let pre_upgrade = sqlx::migrate::Migrator::with_migrations(first);
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&db)
        .create_if_missing(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    pre_upgrade.run(&pool).await.unwrap();

    // A pre-upgrade row, written the way the byte path wrote it: the tag in
    // owner_subject, no kind column yet.
    sqlx::query(
        "INSERT INTO documents (id, app_id, owner_subject, filename, mime, size, sha256,
                                home_node, created_at)
         VALUES ('doc-old', 'app_a', 'abcdef0123456789', 'f.bin', 'application/octet-stream',
                 3, 'x', 'n1', 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Upgrade: Store::open applies 0002 on top of the existing database.
    let store = Store::open(&db, 2).await.unwrap();
    let kind: String = sqlx::query("SELECT subject_kind FROM documents WHERE id = 'doc-old'")
        .fetch_one(&store.pool)
        .await
        .unwrap()
        .get("subject_kind");
    assert_eq!(
        kind, "subject_tag",
        "existing rows are byte-path rows (§2.4); the DEFAULT is the backfill"
    );

    // The upgraded row matches the tag clause, never the raw clause — the
    // exactness the kind column restores (a raw upload of a subject whose
    // value equals this tag must not alias it).
    let by_tag = store
        .list_documents(
            "app_a",
            ListFilter {
                subject_raw: Some("abcdef0123456789"),
                subject_tag: Some("abcdef0123456789"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        by_tag.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["doc-old"],
        "matched via the tag clause only"
    );

    // New uploads still record their own kind on the upgraded database.
    store
        .record_upload(
            NewDocument {
                id: "doc-new",
                app_id: "app_a",
                collection: None,
                owner_subject: "abcdef0123456789",
                owner_subject_kind: SubjectKind::Raw,
                filename: "f.bin",
                mime: "application/octet-stream",
                size: 3,
                sha256: &format!("{:064x}", digest_for("doc-new")),
                home_node: "n1",
                created_at: 2,
            },
            AuditEntry {
                node: "n1",
                app_id: Some("app_a"),
                subject_tag: Some("derived-tag"),
                action: "document.upload",
                document_id: Some("doc-new"),
                ip: Some("127.0.0.1"),
                result: "ok",
                detail: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    let both = store
        .list_documents(
            "app_a",
            ListFilter {
                subject_raw: Some("abcdef0123456789"),
                subject_tag: Some("abcdef0123456789"),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        both.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
        ["doc-old", "doc-new"],
        "post-upgrade raw upload keeps its own kind; both shapes list for their subject"
    );
}
