//! App registry and policy (DESIGN.md §2.3, §2.6, §5.4, §6): the
//! `app_credentials` surface — constant-failure lookup by secret hash,
//! registration, data-class (§5.4) and CORS-allowlist (§2.6) policy, the §6
//! admin views, policy PATCH, secret rotation and revocation. Split out of
//! `manifest.rs` (issue #29, the byte_endpoints file-split precedent): pure
//! code movement, every item still reachable at `crate::manifest::*` via the
//! parent's re-exports.

use sqlx::{FromRow, Row};

use super::{Store, StoreError};

/// An app credential as seen by request handling (§2.3). The secret hash
/// never leaves this module; lookups go by hash. `allowed_origins` is the
/// §2.6 CORS allowlist as stored JSON (`[]` = server-side apps only);
/// `data_class` drives the §5.4 at-rest gate.
#[derive(Debug, Clone, FromRow)]
pub struct AppCredential {
    pub app_id: String,
    pub max_upload_bytes: Option<i64>,
    pub allowed_origins: String,
    pub data_class: String,
    pub quota_bytes: Option<i64>,
    pub quota_objects: Option<i64>,
}

/// §2.3 data classes (§5.4): `identity` is the at-rest gate — registration
/// requires the vps-written LUKS attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataClass {
    General,
    Identity,
}

impl DataClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Identity => "identity",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "general" => Some(Self::General),
            "identity" => Some(Self::Identity),
            _ => None,
        }
    }
}

/// A new app credential to register (§2.3, §6): policy arrives at
/// registration; the secret is stored only as its SHA-256 hash.
#[derive(Debug, Clone)]
pub struct NewAppCredential<'a> {
    pub app_id: &'a str,
    pub secret_hash: &'a str,
    /// §2.6 CORS allowlist, stored as a JSON array of origin strings.
    pub allowed_origins_json: &'a str,
    pub data_class: DataClass,
    pub quota_bytes: Option<i64>,
    pub quota_objects: Option<i64>,
    pub max_upload_bytes: Option<i64>,
    /// §3.2/§9.1.9 per-app soft-delete → hard-delete window override, in
    /// days. `None` = the global `DOKUMENQ_GC_GRACE_DAYS`; `Some(0)` is the
    /// vault's hard-delete contract (the global knob forbids 0, the per-app
    /// override exists exactly to allow it).
    pub gc_grace_days: Option<i64>,
    pub created_at: i64,
}

/// A policy PATCH for one registered app (§6 PATCH, §2.3). `None` = leave
/// the column untouched; the tri-state quota/grace fields use `Some(None)`
/// to CLEAR the override (unlimited / the global window) and `Some(Some(v))`
/// to set it — the HTTP layer validates every set value against the same
/// rules registration enforces (§6 PATCH: "validation identical to
/// registration").
#[derive(Debug, Clone, Default)]
pub struct AppPolicyUpdate {
    /// §2.6 CORS allowlist as stored JSON — `Some("[]")` clears it
    /// (server-side only again).
    pub allowed_origins_json: Option<String>,
    /// §5.4 data class (the same at-rest attestation gate as registration).
    pub data_class: Option<DataClass>,
    pub quota_bytes: Option<Option<i64>>,
    pub quota_objects: Option<Option<i64>>,
    pub max_upload_bytes: Option<Option<i64>>,
    /// §3.2/§9.1.9 per-app grace override; `Some(None)` = inherit the
    /// global window again.
    pub gc_grace_days: Option<Option<i64>>,
}

/// An app as the §6 admin list shows it: policy and state, never secret
/// material (hashes stay in the module).
#[derive(Debug, Clone, FromRow)]
pub struct AppAdminView {
    pub app_id: String,
    pub allowed_origins: String,
    pub data_class: String,
    pub quota_bytes: Option<i64>,
    pub quota_objects: Option<i64>,
    pub max_upload_bytes: Option<i64>,
    /// §3.2 per-app GC grace override (`None` = global default, §9.1.9).
    pub gc_grace_days: Option<i64>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl Store {
    /// Constant-failure lookup of an app by the SHA-256 hex of its presented
    /// bearer secret; revoked credentials never authenticate (§2.3).
    pub async fn find_active_app_by_secret_hash(
        &self,
        secret_hash: &str,
    ) -> Result<Option<AppCredential>, StoreError> {
        Ok(sqlx::query_as::<_, AppCredential>(
            "SELECT app_id, max_upload_bytes, allowed_origins, data_class, quota_bytes,
                    quota_objects
             FROM app_credentials
             WHERE secret_hash = ?1 AND revoked_at IS NULL",
        )
        .bind(secret_hash)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Registers a credential with its §2.3/§2.6/§5.4 policy. Only the
    /// SHA-256 hash of the secret is stored — the plaintext exists solely
    /// in the registration response (§2.3, §6).
    pub async fn insert_app_credential(&self, app: NewAppCredential<'_>) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO app_credentials (app_id, secret_hash, allowed_origins, data_class,
                                        quota_bytes, quota_objects, max_upload_bytes,
                                        gc_grace_days, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(app.app_id)
        .bind(app.secret_hash)
        .bind(app.allowed_origins_json)
        .bind(app.data_class.as_str())
        .bind(app.quota_bytes)
        .bind(app.quota_objects)
        .bind(app.max_upload_bytes)
        .bind(app.gc_grace_days)
        .bind(app.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// §5.4 runtime gate input: the app's stored `data_class` (§2.3).
    /// `None` = unknown app (corrupt state on the byte path — the signed
    /// URL names an app that just verified, so the row must exist).
    pub async fn find_app_data_class(&self, app_id: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT data_class FROM app_credentials WHERE app_id = ?1")
            .bind(app_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| r.get("data_class")))
    }

    /// The §2.6 CORS allowlist for one app (by id). `None` = unknown app;
    /// `Some(vec![])` = server-side app (no browser origins). Parsing the
    /// stored JSON here keeps every consumer on one contract.
    pub async fn find_app_allowed_origins(
        &self,
        app_id: &str,
    ) -> Result<Option<Vec<String>>, StoreError> {
        let row = sqlx::query("SELECT allowed_origins FROM app_credentials WHERE app_id = ?1")
            .bind(app_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            None => Ok(None),
            Some(r) => {
                let raw: String = r.get("allowed_origins");
                let origins = serde_json::from_str(&raw)
                    .map_err(|e| StoreError::Query(format!("corrupt allowed_origins: {e}")))?;
                Ok(Some(origins))
            }
        }
    }

    /// Lists every registered app for the §6 admin view (policy + state,
    /// never secret material).
    pub async fn list_apps(&self) -> Result<Vec<AppAdminView>, StoreError> {
        Ok(sqlx::query_as::<_, AppAdminView>(
            "SELECT app_id, allowed_origins, data_class, quota_bytes, quota_objects,
                    max_upload_bytes, gc_grace_days, created_at, revoked_at
             FROM app_credentials
             ORDER BY created_at ASC, app_id ASC",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Revokes a credential (§2.3, §6): sets `revoked_at`; outstanding
    /// signed URLs die within one TTL, and the app token stops
    /// authenticating immediately. Returns `false` for an unknown app.
    pub async fn revoke_app(&self, app_id: &str, revoked_at: i64) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE app_credentials SET revoked_at = ?1 WHERE app_id = ?2")
            .bind(revoked_at)
            .bind(app_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// One app as the §6 admin view — the single-app form of
    /// [`Store::list_apps`] (policy + state, never secret material). `None`
    /// = unknown app (the caller maps it to the admin-surface typed 404).
    pub async fn find_app_admin_view(
        &self,
        app_id: &str,
    ) -> Result<Option<AppAdminView>, StoreError> {
        Ok(sqlx::query_as::<_, AppAdminView>(
            "SELECT app_id, allowed_origins, data_class, quota_bytes, quota_objects,
                    max_upload_bytes, gc_grace_days, created_at, revoked_at
             FROM app_credentials
             WHERE app_id = ?1",
        )
        .bind(app_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Applies a policy PATCH to one registered app (§6 PATCH, §2.3): only
    /// the provided fields change (`None` = leave untouched), each provided
    /// value having been validated by the caller against the SAME rules
    /// registration enforces — the validation lives at the HTTP surface so
    /// registration and PATCH cannot drift. `Some(None)` in the tri-state
    /// quota/grace fields clears the override (back to unlimited / the
    /// global window); `allowed_origins_json`/`data_class` are `Some` when
    /// they should be SET (a cleared allowlist is the `"[]"` JSON).
    ///
    /// Returns the refreshed [`AppAdminView`], or `None` when the app is
    /// unknown (nothing mutated). Revoked apps stay patchable: the row is
    /// the policy of record and revocation gates authentication, not
    /// administration.
    pub async fn update_app_policy(
        &self,
        app_id: &str,
        update: AppPolicyUpdate,
    ) -> Result<Option<AppAdminView>, StoreError> {
        let mut sets: usize = 0;
        let mut qb = sqlx::QueryBuilder::new("UPDATE app_credentials SET ");
        if let Some(origins_json) = update.allowed_origins_json {
            qb.push("allowed_origins = ").push_bind(origins_json);
            sets += 1;
        }
        if let Some(data_class) = update.data_class {
            if sets > 0 {
                qb.push(", ");
            }
            qb.push("data_class = ").push_bind(data_class.as_str());
            sets += 1;
        }
        for (column, value) in [
            ("quota_bytes", update.quota_bytes),
            ("quota_objects", update.quota_objects),
            ("max_upload_bytes", update.max_upload_bytes),
            ("gc_grace_days", update.gc_grace_days),
        ] {
            if let Some(value) = value {
                if sets > 0 {
                    qb.push(", ");
                }
                qb.push(column).push(" = ").push_bind(value);
                sets += 1;
            }
        }
        if sets == 0 {
            // An empty PATCH is a read of the current policy — still 404 for
            // an unknown app, so the caller must check existence either way.
            return self.find_app_admin_view(app_id).await;
        }
        qb.push(" WHERE app_id = ").push_bind(app_id);
        let result = qb.build().execute(&self.pool).await?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        self.find_app_admin_view(app_id).await
    }

    /// Rotates an app secret (§6 rotate, §2.3 "rotation = issue new
    /// credential, revoke old"): the stored hash is REPLACED, so the old
    /// secret stops authenticating immediately — there is no
    /// `secret_prev_hash` overlap window in the shipped schema (DESIGN.md
    /// §3.2/§5.12 sketch it; the delta is disclosed in API.md §9), mirroring
    /// revoke's immediacy. Returns the refreshed [`AppAdminView`], or `None`
    /// for an unknown app (nothing mutated). A 256-bit random hash
    /// colliding with another app's UNIQUE `secret_hash` is the only
    /// rejection — practically impossible, and a 500 is the honest answer
    /// to a broken RNG.
    pub async fn rotate_app_secret(
        &self,
        app_id: &str,
        secret_hash: &str,
    ) -> Result<Option<AppAdminView>, StoreError> {
        let result = sqlx::query("UPDATE app_credentials SET secret_hash = ?1 WHERE app_id = ?2")
            .bind(secret_hash)
            .bind(app_id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        self.find_app_admin_view(app_id).await
    }
}
