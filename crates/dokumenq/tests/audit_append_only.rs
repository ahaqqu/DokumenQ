//! §5.5 audit-log tamper resistance: append-only is enforced BY
//! CONSTRUCTION (migration 0008 triggers, amendment 1 #7) — UPDATE and
//! DELETE on `audit_log` abort at the database level, so no bug, no ops
//! one-liner, and no future code path can rewrite history. The service's
//! INSERT paths keep working (a tamper defense that breaks the audit itself
//! would be self-defeating).

use std::path::PathBuf;

use dokumenq::config::Config;
use dokumenq::manifest::{AuditEntry, Store};
use dokumenq::util;

async fn store() -> (Store, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data_root: PathBuf = dir.path().join("root");
    let config = Config {
        data_root: data_root.clone(),
        node_id: "node-test".into(),
        registry_path: data_root.join("config").join("registry.json"),
        signing_secret_file: data_root.join("config").join("secrets").join("signing.key"),
        admin_token_file: data_root.join("config").join("secrets").join("admin.token"),
        base_url: "https://dokumenq.ahaqqu.com".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_listen_addr: "127.0.0.1:8081".parse().unwrap(),
        role: dokumenq::config::Role::ControlData,
        max_upload_bytes_ceiling: 100 * 1024 * 1024,
        disk_watermark_pct: 90,
        at_rest_attestation_file: None,
        signing_key_previous_file: None,
        subject_tag_key_file: None,
        max_upload_bytes_default: 1_000,
        signed_url_ttl_max: 300,
        gc_grace_days: 30,
        log_level: "info".into(),
        rate_limits: dokumenq::config::RateLimitConfig::default(),
        client_ip: Default::default(),
    };
    config.ensure_dirs().unwrap();
    let store = Store::open(&config.manifest_db_path(), 2).await.unwrap();
    (store, dir)
}

async fn seed_one_row(store: &Store) -> i64 {
    store
        .audit(AuditEntry {
            node: "node-test",
            app_id: Some("app-fixture"),
            subject_tag: Some("tag-fixture"),
            action: "object.get",
            document_id: Some("doc-fixture"),
            ip: Some("127.0.0.1"),
            request_id: Some("req-fixture"),
            result: "ok",
            detail: None,
        })
        .await
        .unwrap();
    let row: (i64,) = sqlx::query_as("SELECT MAX(id) FROM audit_log")
        .fetch_one(store.pool())
        .await
        .unwrap();
    row.0
}

#[tokio::test]
async fn updating_an_audit_row_is_refused_by_the_database() {
    let (store, _dir) = store().await;
    let id = seed_one_row(&store).await;

    let err = sqlx::query("UPDATE audit_log SET result = 'forged' WHERE id = ?1")
        .bind(id)
        .execute(store.pool())
        .await
        .expect_err("§5.5: the append-only trigger must abort the UPDATE");
    let message = err.to_string();
    assert!(
        message.contains("audit_log is append-only"),
        "the trigger's message is the contract: {message}"
    );

    // The row is untouched — the abort rolled the statement back.
    let row: (String,) = sqlx::query_as("SELECT result FROM audit_log WHERE id = ?1")
        .bind(id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(row.0, "ok", "no forged value ever landed");
}

#[tokio::test]
async fn deleting_an_audit_row_is_refused_by_the_database() {
    let (store, _dir) = store().await;
    let id = seed_one_row(&store).await;

    let err = sqlx::query("DELETE FROM audit_log WHERE id = ?1")
        .bind(id)
        .execute(store.pool())
        .await
        .expect_err("§5.5: the append-only trigger must abort the DELETE");
    assert!(err.to_string().contains("audit_log is append-only"));

    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count.0, 1, "the row survives the delete attempt");
}

#[tokio::test]
async fn the_refusal_holds_inside_transactions_and_for_bulk_shapes() {
    let (store, _dir) = store().await;
    seed_one_row(&store).await;

    // A transaction that tries to rewrite history aborts as a whole — the
    // trigger is not bypassed by wrapping.
    let mut tx = store.pool().begin().await.unwrap();
    let err = sqlx::query("UPDATE audit_log SET action = 'rewritten'")
        .execute(&mut *tx)
        .await
        .expect_err("the trigger fires inside a transaction too");
    assert!(err.to_string().contains("audit_log is append-only"));
    drop(tx);

    // Bulk shapes are equally refused (no WHERE-clause escape hatch).
    for sql in [
        "UPDATE audit_log SET result = 'x'",
        "DELETE FROM audit_log",
        "UPDATE OR REPLACE audit_log SET result = 'x'",
    ] {
        let err = sqlx::query(sql).execute(store.pool()).await.expect_err(sql);
        assert!(
            err.to_string().contains("audit_log is append-only"),
            "{sql} must be refused"
        );
    }
}

#[tokio::test]
async fn inserts_keep_working_after_the_triggers_exist() {
    let (store, _dir) = store().await;
    let first = seed_one_row(&store).await;
    let second = seed_one_row(&store).await;
    assert_eq!(second, first + 1, "the append path is unharmed");

    // Multi-statement transactions that only INSERT still commit.
    let mut tx = store.pool().begin().await.unwrap();
    for _ in 0..3 {
        sqlx::query(
            "INSERT INTO audit_log (ts, app_id, subject_tag, action, document_id, node, ip,
                                    result, detail, request_id)
             VALUES (?1, 'app-fixture', 'tag-fixture', 'authorize.mint', NULL, 'node-test',
                     '127.0.0.1', 'ok', NULL, NULL)",
        )
        .bind(util::unix_now())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count.0, 5);
}
