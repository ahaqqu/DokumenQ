//! Configuration surface (DESIGN.md §7.3).
//!
//! The service reads env var **names** with safe defaults and fails fast,
//! collecting *all* missing required variables into one error. Secret values
//! never appear in configuration (§5.9): secrets live in root-owned 0600
//! files whose *paths* are given by env var, and are loaded via
//! [`Secrets::load`] into zeroizing memory.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use subtle::ConstantTimeEq;
use thiserror::Error;
use tracing_subscriber::filter::LevelFilter;
use url::Url;
use zeroize::Zeroizing;

use crate::client_ip::ClientIpPolicy;
use crate::signing::{SigningKey, TTL_MAX_HARD_CAP_SECS};
use crate::util;

pub const ENV_DATA_ROOT: &str = "DOKUMENQ_DATA_ROOT";
pub const ENV_NODE_ID: &str = "DOKUMENQ_NODE_ID";
pub const ENV_REGISTRY_PATH: &str = "DOKUMENQ_REGISTRY_PATH";
pub const ENV_SIGNING_SECRET_FILE: &str = "DOKUMENQ_SIGNING_SECRET_FILE";
pub const ENV_ADMIN_TOKEN_FILE: &str = "DOKUMENQ_ADMIN_TOKEN_FILE";
pub const ENV_BASE_URL: &str = "DOKUMENQ_BASE_URL";
pub const ENV_LISTEN_ADDR: &str = "DOKUMENQ_LISTEN_ADDR";
pub const ENV_ADMIN_LISTEN_ADDR: &str = "DOKUMENQ_ADMIN_LISTEN_ADDR";
pub const ENV_ROLE: &str = "DOKUMENQ_ROLE";
pub const ENV_MAX_UPLOAD_BYTES: &str = "DOKUMENQ_MAX_UPLOAD_BYTES_DEFAULT";
pub const ENV_MAX_UPLOAD_BYTES_CEILING: &str = "DOKUMENQ_MAX_UPLOAD_BYTES_CEILING";
pub const ENV_DISK_WATERMARK_PCT: &str = "DOKUMENQ_DISK_WATERMARK_PCT";
pub const ENV_AT_REST_ATTESTATION_FILE: &str = "DOKUMENQ_AT_REST_ATTESTATION_FILE";
pub const ENV_SIGNING_KEY_PREVIOUS_FILE: &str = "DOKUMENQ_SIGNING_KEY_PREVIOUS_FILE";
pub const ENV_SUBJECT_TAG_KEY_FILE: &str = "DOKUMENQ_SUBJECT_TAG_KEY_FILE";
pub const ENV_TTL_MAX: &str = "DOKUMENQ_SIGNED_URL_TTL_MAX";
pub const ENV_GC_GRACE_DAYS: &str = "DOKUMENQ_GC_GRACE_DAYS";
pub const ENV_LOG_LEVEL: &str = "DOKUMENQ_LOG_LEVEL";
pub const ENV_TRUSTED_PROXY_CIDRS: &str = "DOKUMENQ_TRUSTED_PROXY_CIDRS";
pub const ENV_CLIENT_IP_HEADER: &str = "DOKUMENQ_CLIENT_IP_HEADER";
pub const ENV_RATE_LIMIT_AUTHORIZE_APP_PER_MIN: &str = "DOKUMENQ_RATE_LIMIT_AUTHORIZE_APP_PER_MIN";
pub const ENV_RATE_LIMIT_IP_PER_MIN: &str = "DOKUMENQ_RATE_LIMIT_IP_PER_MIN";
pub const ENV_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN: &str =
    "DOKUMENQ_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN";
pub const ENV_RATE_LIMIT_BUCKETS_MAX: &str = "DOKUMENQ_RATE_LIMIT_BUCKETS_MAX";

/// Data root — the single self-contained root (§7.2).
pub const DEFAULT_DATA_ROOT: &str = "/srv/dokumenq";
/// Loopback listener for the reverse proxy (§7.3); TLS terminates at nginx.
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8080";
/// Admin listener (§2.5.2): internal/admin + metrics only, **never proxied**.
pub const DEFAULT_ADMIN_LISTEN_ADDR: &str = "127.0.0.1:8081";
/// Trusted-proxy CIDR list default (§2.5.1/§5.10): loopback only. The
/// public listener binds loopback (the unit floor, §7.1) and nginx is its
/// only proxy peer; the vps env template may widen this deliberately
/// (it ships `127.0.0.0/8`) — an empty value trusts no peer at all.
pub const DEFAULT_TRUSTED_PROXY_CIDRS: &str = "127.0.0.1/32,::1/128";
/// Forwarding-header default (§2.5.1/§7.4): the header the vhost OVERWRITES
/// with `$remote_addr`, so the value the app sees is the true client
/// (never client-supplied).
pub const DEFAULT_CLIENT_IP_HEADER: &str = "x-forwarded-for";
/// Default per-object cap (§7.3, amendment 1 #6): 10 MiB, matching RumaQ's
/// pinned vault policy instead of the former 100 MiB implicit default.
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 10 * 1024 * 1024;
/// Hard ceiling an app-level `max_upload_bytes` override may not exceed
/// (§7.3, amendment 1 #6).
pub const DEFAULT_MAX_UPLOAD_BYTES_CEILING: u64 = 100 * 1024 * 1024;
/// Uploads answer 503 and readiness flips above this used-% (§7.5).
pub const DEFAULT_DISK_WATERMARK_PCT: u32 = 90;
/// Soft-delete → hard-delete window (§9 Q6: 30 days confirmed).
pub const DEFAULT_GC_GRACE_DAYS: u32 = 30;
pub const DEFAULT_LOG_LEVEL: &str = "info";
/// `/v1/authorize` per-app token bucket (§5.7: "default 60/min").
pub const DEFAULT_RATE_LIMIT_AUTHORIZE_APP_PER_MIN: u32 = 60;
/// Per-IP token-bucket rate shared by the §5.7 surfaces (authorize,
/// documents CRUD, byte endpoints), each surface carrying its own bucket.
/// §5.7 names no default; 100/min mirrors RumaQ's per-IP API posture (the
/// first consumer, `RATE_LIMIT_MAX_REQUESTS` default 100/60 s, applied
/// before auth so unauthenticated bursts are throttled too).
pub const DEFAULT_RATE_LIMIT_IP_PER_MIN: u32 = 100;
/// Per-subject signed-PUT upload bucket (§5.7: 20/min, matching RumaQ's
/// vault).
pub const DEFAULT_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN: u32 = 20;
/// LRU cap on tracked buckets (§5.7 memory guard): 16 Ki buckets keep the
/// limiter heap at a few MB worst case regardless of key-flood size.
pub const DEFAULT_RATE_LIMIT_BUCKETS_MAX: u32 = 16_384;
/// Upper bound for every per-minute rate: a rate of zero would silently
/// disable a limit, and anything past a million is a misconfiguration.
const MAX_RATE_LIMIT_PER_MIN: u64 = 1_000_000;
/// Upper bound for the tracked-bucket cap (the LRU guard exists to bound
/// memory; a cap past this is indistinguishable from none).
const MAX_RATE_LIMIT_BUCKETS: u64 = 1_000_000;

/// Rate-limit values (§5.7, §7.3). Every value is validated fail-fast:
/// 0 would disable a limit outright, so the accepted range is 1..=max.
/// Token-bucket burst capacity is the per-minute rate itself (one minute's
/// worth of burst), the single §7.3 knob — no separate capacity variables.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    pub authorize_app_per_min: u32,
    pub ip_per_min: u32,
    pub upload_subject_per_min: u32,
    pub buckets_max: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            authorize_app_per_min: DEFAULT_RATE_LIMIT_AUTHORIZE_APP_PER_MIN,
            ip_per_min: DEFAULT_RATE_LIMIT_IP_PER_MIN,
            upload_subject_per_min: DEFAULT_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN,
            buckets_max: DEFAULT_RATE_LIMIT_BUCKETS_MAX,
        }
    }
}

/// HMAC signing keys must carry at least 256 bits (§5.2).
const MIN_SIGNING_KEY_BYTES: usize = 32;

/// This node's cluster role (§4.1, §7.3). The M1 single-node MVP is the same
/// binary with `role = control+data`; the split roles arrive with the M3
/// cluster slice and are rejected here so a misconfigured deploy fails fast
/// instead of half-serving a role the binary cannot honor yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Role {
    /// Authoritative manifest + credentials + byte serving on one node.
    #[default]
    ControlData,
}

impl Role {
    /// Parses the §7.3 value set. `control` / `data` are M3 values: rejected
    /// with a pointer to the milestone, never silently downgraded.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "control+data" => Ok(Self::ControlData),
            "control" | "data" => Err(format!(
                "{raw:?} is an M3 cluster role; the M1 binary only supports \"control+data\""
            )),
            other => Err(format!(
                "unknown role {other:?}; expected \"control+data\" (M1) or \"control\"/\"data\" (M3)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub data_root: PathBuf,
    pub node_id: String,
    pub registry_path: PathBuf,
    pub signing_secret_file: PathBuf,
    pub admin_token_file: PathBuf,
    /// Public base URL used inside signed URLs (§2.4), normalized without a
    /// trailing slash.
    pub base_url: String,
    pub listen_addr: SocketAddr,
    /// Admin listener (§2.5.2): `/v1/internal/admin/*` + `/metrics` only,
    /// **never proxied** — the bind is the boundary, so it must be loopback.
    pub admin_listen_addr: SocketAddr,
    /// §2.5.1/§5.10 client-IP trust policy: which TCP peers may carry the
    /// forwarding header (`DOKUMENQ_TRUSTED_PROXY_CIDRS`, default loopback
    /// only) and which header carries the client address
    /// (`DOKUMENQ_CLIENT_IP_HEADER`, default `X-Forwarded-For`, the header
    /// the vhost overwrites). The resolved address feeds the §5.7 limiter
    /// and the §5.5 audit rows — never authorization.
    pub client_ip: ClientIpPolicy,
    /// Cluster role (§4.1): M1 ships `control+data` only.
    pub role: Role,
    pub max_upload_bytes_default: u64,
    /// Hard ceiling any per-app `max_upload_bytes` override is clamped to
    /// (§7.3, amendment 1 #6).
    pub max_upload_bytes_ceiling: u64,
    /// Disk used-% above which uploads answer 503 and readiness flips
    /// (§7.5, `DOKUMENQ_DISK_WATERMARK_PCT`).
    pub disk_watermark_pct: u32,
    /// Optional vps-written LUKS attestation file (§5.4): required to be
    /// present and readable for `data_class = identity` registrations.
    pub at_rest_attestation_file: Option<PathBuf>,
    /// Optional previous-epoch signing key (§5.12): accepted for
    /// verification while configured; the operator retires it after one
    /// TTL window past rotation.
    pub signing_key_previous_file: Option<PathBuf>,
    /// Purpose-separated subject-tag key (§5.12). `None` = fall back to the
    /// signing key with a startup warning (single-node default).
    pub subject_tag_key_file: Option<PathBuf>,
    /// Cap on client-requested TTL; must satisfy TTL ≤ 300 s (§5.2, §7.3).
    pub signed_url_ttl_max: u64,
    pub gc_grace_days: u32,
    pub log_level: String,
    /// §5.7 rate-limit values (see [`RateLimitConfig`]).
    pub rate_limits: RateLimitConfig,
}

impl Config {
    /// Reads the process environment (§7.3). Fails fast, listing every
    /// missing required variable at once.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(|name| std::env::var(name).ok())
    }

    /// Pure loader: `lookup` abstracts the environment so tests never touch
    /// process-global env state.
    pub fn load(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut missing: Vec<&'static str> = Vec::new();
        let mut get = |name: &'static str| match lookup(name) {
            Some(v) if !v.trim().is_empty() => Some(v),
            _ => {
                missing.push(name);
                None
            }
        };

        let node_id = get(ENV_NODE_ID);
        let signing_secret_file = get(ENV_SIGNING_SECRET_FILE);
        let admin_token_file = get(ENV_ADMIN_TOKEN_FILE);
        let base_url = get(ENV_BASE_URL);
        if !missing.is_empty() {
            return Err(ConfigError::Missing(missing.join(", ")));
        }

        let data_root = lookup(ENV_DATA_ROOT)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_ROOT));

        let registry_path = lookup(ENV_REGISTRY_PATH)
            .map(PathBuf::from)
            .unwrap_or_else(|| data_root.join("config").join("registry.json"));

        let listen_addr = lookup(ENV_LISTEN_ADDR)
            .unwrap_or_else(|| DEFAULT_LISTEN_ADDR.to_string())
            .parse()
            .map_err(|e| ConfigError::Invalid(format!("{ENV_LISTEN_ADDR}: {e}")))?;

        // §2.5.2: the admin listener is never proxied — the loopback bind IS
        // the boundary, so a non-loopback value is a startup error, not a
        // runtime surprise.
        let admin_listen_addr: SocketAddr = lookup(ENV_ADMIN_LISTEN_ADDR)
            .unwrap_or_else(|| DEFAULT_ADMIN_LISTEN_ADDR.to_string())
            .parse()
            .map_err(|e| ConfigError::Invalid(format!("{ENV_ADMIN_LISTEN_ADDR}: {e}")))?;
        if !admin_listen_addr.ip().is_loopback() {
            return Err(ConfigError::Invalid(format!(
                "{ENV_ADMIN_LISTEN_ADDR} must be loopback (the admin listener is never proxied, §2.5.2)"
            )));
        }

        // §2.5.1/§5.10: the client-IP trust policy parses fail-fast. A
        // malformed CIDR or header name is a startup error, never a silent
        // fallback (a typo'd trust list that parsed to "trust nothing" would
        // silently re-collapse every client into one peer-keyed bucket).
        let client_ip = ClientIpPolicy {
            trusted_proxies: match lookup(ENV_TRUSTED_PROXY_CIDRS) {
                None => Default::default(),
                Some(raw) => crate::client_ip::TrustedProxyCidrs::parse(&raw)
                    .map_err(|e| ConfigError::Invalid(format!("{ENV_TRUSTED_PROXY_CIDRS}: {e}")))?,
            },
            client_ip_header: lookup(ENV_CLIENT_IP_HEADER)
                .unwrap_or_else(|| DEFAULT_CLIENT_IP_HEADER.to_string())
                .trim()
                .parse()
                .map_err(|e| {
                    ConfigError::Invalid(format!(
                        "{ENV_CLIENT_IP_HEADER}: {e} is not a valid header name"
                    ))
                })?,
        };

        let role = match lookup(ENV_ROLE) {
            None => Role::default(),
            Some(raw) => {
                Role::parse(&raw).map_err(|e| ConfigError::Invalid(format!("{ENV_ROLE}: {e}")))?
            }
        };

        let base_url = normalize_base_url(&base_url.unwrap())
            .map_err(|e| ConfigError::Invalid(format!("{ENV_BASE_URL}: {e}")))?;

        let signed_url_ttl_max = parse_u64(lookup(ENV_TTL_MAX), DEFAULT_TTL_MAX_SECS, ENV_TTL_MAX)?;
        if signed_url_ttl_max == 0 || signed_url_ttl_max > TTL_MAX_HARD_CAP_SECS {
            return Err(ConfigError::Invalid(format!(
                "{ENV_TTL_MAX} must be in 1..={TTL_MAX_HARD_CAP_SECS} (§5.2: TTL ≤ 300 s)"
            )));
        }

        let max_upload_bytes_default = parse_u64(
            lookup(ENV_MAX_UPLOAD_BYTES),
            DEFAULT_MAX_UPLOAD_BYTES,
            ENV_MAX_UPLOAD_BYTES,
        )?;
        if max_upload_bytes_default == 0 {
            return Err(ConfigError::Invalid(format!(
                "{ENV_MAX_UPLOAD_BYTES} must be > 0"
            )));
        }

        let max_upload_bytes_ceiling = parse_u64(
            lookup(ENV_MAX_UPLOAD_BYTES_CEILING),
            DEFAULT_MAX_UPLOAD_BYTES_CEILING,
            ENV_MAX_UPLOAD_BYTES_CEILING,
        )?;
        if max_upload_bytes_ceiling == 0 {
            return Err(ConfigError::Invalid(format!(
                "{ENV_MAX_UPLOAD_BYTES_CEILING} must be > 0"
            )));
        }
        // The ceiling bounds the per-app override (§7.3): a default above it
        // would make the ceiling meaningless.
        if max_upload_bytes_default > max_upload_bytes_ceiling {
            return Err(ConfigError::Invalid(format!(
                "{ENV_MAX_UPLOAD_BYTES} must not exceed {ENV_MAX_UPLOAD_BYTES_CEILING}"
            )));
        }

        let disk_watermark_pct = parse_u64(
            lookup(ENV_DISK_WATERMARK_PCT),
            u64::from(DEFAULT_DISK_WATERMARK_PCT),
            ENV_DISK_WATERMARK_PCT,
        )?;
        // 0 would disable the watermark (a full disk stops being a clean
        // 503), 100 would flip readiness at every request; both are
        // misconfigurations, rejected fail-fast (§7.3).
        if !(1..=99).contains(&disk_watermark_pct) {
            return Err(ConfigError::Invalid(format!(
                "{ENV_DISK_WATERMARK_PCT} must be in 1..=99"
            )));
        }
        let disk_watermark_pct = u32::try_from(disk_watermark_pct)
            .map_err(|_| ConfigError::Invalid(format!("{ENV_DISK_WATERMARK_PCT} out of range")))?;

        let at_rest_attestation_file = lookup(ENV_AT_REST_ATTESTATION_FILE).map(PathBuf::from);
        let signing_key_previous_file = lookup(ENV_SIGNING_KEY_PREVIOUS_FILE).map(PathBuf::from);
        let subject_tag_key_file = lookup(ENV_SUBJECT_TAG_KEY_FILE).map(PathBuf::from);

        let gc_grace_days = parse_u64(
            lookup(ENV_GC_GRACE_DAYS),
            u64::from(DEFAULT_GC_GRACE_DAYS),
            ENV_GC_GRACE_DAYS,
        )?;
        let gc_grace_days = u32::try_from(gc_grace_days)
            .map_err(|_| ConfigError::Invalid(format!("{ENV_GC_GRACE_DAYS} out of range")))?;
        // §9 Q6 pins the grace window as an explicit owner decision; a 0-day
        // window would collect every soft-deleted row (and its bytes) the
        // moment it exists — the undo window silently disabled by a config
        // typo. Same zero-rejection as max_upload_bytes and the rate limits
        // (§7.3 fail-fast).
        if gc_grace_days == 0 {
            return Err(ConfigError::Invalid(format!(
                "{ENV_GC_GRACE_DAYS} must be > 0 (a 0-day grace disables the §9 Q6 undo window)"
            )));
        }

        let node_id = node_id.unwrap();
        if node_id.len() > 128 {
            return Err(ConfigError::Invalid(format!("{ENV_NODE_ID} too long")));
        }

        let log_level = lookup(ENV_LOG_LEVEL).unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_string());
        if log_level.trim().is_empty() || !valid_log_filter(&log_level) {
            return Err(ConfigError::Invalid(format!(
                "{ENV_LOG_LEVEL} is not a valid log filter; use one of trace, debug, info, warn, error, off (or target=level directives)"
            )));
        }

        let rate_limits = RateLimitConfig {
            authorize_app_per_min: parse_rate_limit(
                lookup(ENV_RATE_LIMIT_AUTHORIZE_APP_PER_MIN),
                DEFAULT_RATE_LIMIT_AUTHORIZE_APP_PER_MIN,
                ENV_RATE_LIMIT_AUTHORIZE_APP_PER_MIN,
                MAX_RATE_LIMIT_PER_MIN,
            )?,
            ip_per_min: parse_rate_limit(
                lookup(ENV_RATE_LIMIT_IP_PER_MIN),
                DEFAULT_RATE_LIMIT_IP_PER_MIN,
                ENV_RATE_LIMIT_IP_PER_MIN,
                MAX_RATE_LIMIT_PER_MIN,
            )?,
            upload_subject_per_min: parse_rate_limit(
                lookup(ENV_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN),
                DEFAULT_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN,
                ENV_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN,
                MAX_RATE_LIMIT_PER_MIN,
            )?,
            buckets_max: parse_rate_limit(
                lookup(ENV_RATE_LIMIT_BUCKETS_MAX),
                DEFAULT_RATE_LIMIT_BUCKETS_MAX,
                ENV_RATE_LIMIT_BUCKETS_MAX,
                MAX_RATE_LIMIT_BUCKETS,
            )?,
        };

        Ok(Self {
            data_root,
            node_id,
            registry_path,
            signing_secret_file: PathBuf::from(signing_secret_file.unwrap()),
            admin_token_file: PathBuf::from(admin_token_file.unwrap()),
            base_url,
            listen_addr,
            admin_listen_addr,
            client_ip,
            role,
            max_upload_bytes_default,
            max_upload_bytes_ceiling,
            disk_watermark_pct,
            at_rest_attestation_file,
            signing_key_previous_file,
            subject_tag_key_file,
            signed_url_ttl_max,
            gc_grace_days,
            log_level: lookup(ENV_LOG_LEVEL).unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_string()),
            rate_limits,
        })
    }

    /// Creates the state directories the service owns (§7.2). State dirs are
    /// never hand-edited (AGENTS.md); the service creates them itself.
    /// `snapshots/` holds the hourly WAL-safe manifest snapshots (§5.6).
    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(self.data_root.join("data"))?;
        std::fs::create_dir_all(self.data_root.join("manifest"))?;
        std::fs::create_dir_all(self.data_root.join("snapshots"))?;
        Ok(())
    }

    /// Snapshot directory for the hourly manifest snapshots (§5.6).
    pub fn snapshots_dir(&self) -> PathBuf {
        self.data_root.join("snapshots")
    }

    /// §5.4 at-rest gate for `data_class = identity` (amendment 1 #4): the
    /// registration of an identity-class app is refused unless the
    /// vps-written attestation file exists and is readable. A missing
    /// `DOKUMENQ_AT_REST_ATTESTATION_FILE` configuration is itself the
    /// refusal: no attestation was provisioned for this host.
    pub fn at_rest_attested(&self) -> bool {
        self.at_rest_attestation_file
            .as_ref()
            .is_some_and(|path| path.is_file())
    }

    /// Readiness probe: data root reachable (§6).
    pub fn data_root_reachable(&self) -> bool {
        self.data_root.join("data").is_dir() && self.data_root.join("manifest").is_dir()
    }

    /// SQLite manifest location (§7.2).
    pub fn manifest_db_path(&self) -> PathBuf {
        self.data_root.join("manifest").join("dokumenq.db")
    }
}

pub const DEFAULT_TTL_MAX_SECS: u64 = TTL_MAX_HARD_CAP_SECS;

fn parse_u64(raw: Option<String>, default: u64, name: &str) -> Result<u64, ConfigError> {
    match raw {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map_err(|e| ConfigError::Invalid(format!("{name}: {e}"))),
    }
}

/// Parses a rate-limit value with its safe default, rejecting 0 (which would
/// silently disable the limit) and values past `max` (§7.3 fail-fast).
fn parse_rate_limit(
    raw: Option<String>,
    default: u32,
    name: &str,
    max: u64,
) -> Result<u32, ConfigError> {
    let value = parse_u64(raw, u64::from(default), name)?;
    if value == 0 || value > max {
        return Err(ConfigError::Invalid(format!("{name} must be in 1..={max}")));
    }
    u32::try_from(value).map_err(|_| ConfigError::Invalid(format!("{name} out of range")))
}

/// Fail-fast validation for the log filter (§7.3): an invalid
/// `DOKUMENQ_LOG_LEVEL` is a startup error, never a silent fallback. A bare
/// word must parse as a level — [`tracing_subscriber::EnvFilter`] would
/// otherwise silently accept it as a *target* directive and mute the
/// service, which is exactly the swallowed-misconfiguration this check
/// forbids. Directive-style values (`target=level`, span syntax) go through
/// EnvFilter's own validation.
fn valid_log_filter(value: &str) -> bool {
    if !value.contains('=') && !value.contains('[') {
        return value.parse::<LevelFilter>().is_ok();
    }
    tracing_subscriber::EnvFilter::try_new(value).is_ok()
}

/// Validates and normalizes the base URL: http(s) only, no credentials, no
/// query or fragment (they would corrupt signed-URL minting, §2.4).
fn normalize_base_url(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw).map_err(|e| e.to_string())?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err("must be http(s)".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("credentials in the base URL are not allowed".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("query or fragment not allowed".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Secrets loaded from root-owned files (§5.9). Held in zeroizing memory;
/// never logged, never serialized, never in fixtures. `subject_tag_key`
/// falls back to the signing key (the §7.3 single-node default) — main
/// logs the warning so the operator knows rotation will rewrite audit
/// tags until a separate key is provisioned.
#[derive(Debug, Clone)]
pub struct Secrets {
    pub signing_key: SigningKey,
    pub signing_key_previous: Option<SigningKey>,
    pub subject_tag_key: SigningKey,
    pub admin_token: AdminToken,
}

impl Secrets {
    pub fn load(config: &Config) -> Result<Self, SecretsError> {
        let signing_key = SigningKey::from_file(&config.signing_secret_file)?;
        let signing_key_previous = match &config.signing_key_previous_file {
            Some(path) => Some(SigningKey::from_file_with(path, |p, e| {
                SecretsError::SigningKeyPreviousRead(p, e)
            })?),
            None => None,
        };
        let subject_tag_key = match &config.subject_tag_key_file {
            Some(path) => SigningKey::from_file_with(path, SecretsError::SubjectTagKeyRead)?,
            // §7.3 documented fallback: same key, warned about at startup.
            None => signing_key.clone(),
        };
        Ok(Self {
            signing_key,
            signing_key_previous,
            subject_tag_key,
            admin_token: AdminToken::from_file(&config.admin_token_file)?,
        })
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variables: {0}")]
    Missing(String),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Error)]
pub enum SecretsError {
    #[error("signing secret file unreadable ({0}): {1}")]
    SigningSecretRead(String, String),
    #[error("signing secret must be at least {MIN_SIGNING_KEY_BYTES} bytes (256-bit key, §5.2)")]
    SigningSecretTooShort,
    #[error("admin token file unreadable ({0}): {1}")]
    AdminTokenRead(String, String),
    #[error("admin token file is empty")]
    AdminTokenEmpty,
    #[error("previous signing key file unreadable ({0}): {1}")]
    SigningKeyPreviousRead(String, String),
    #[error("subject-tag key file unreadable ({0}): {1}")]
    SubjectTagKeyRead(String, String),
    /// §5.9 fail-closed: a secret path must BE a regular file — a symlink,
    /// FIFO or directory on a secret path is a provisioning fault (a symlink
    /// would silently retarget a secret onto attacker-controllable state).
    #[error("secret file {0} is not a regular file (§5.9)")]
    SecretFileNotRegular(String),
    /// §5.9 fail-closed: group/world-accessible secrets are rejected — the
    /// file must be owner-only (0600), matching the provisioning contract.
    /// The exception is the systemd credential mount (§5.9/§7.1): entries
    /// under `$CREDENTIALS_DIRECTORY` are staged 0444 by systemd inside a
    /// root-owned, unit-scoped, read-only directory — the exposure boundary
    /// there is the mount itself, not the file mode.
    #[error("secret file {0} is group/world-accessible (§5.9 requires owner-only 0600)")]
    SecretFilePermissions(String),
}

/// §5.9: "On startup the service asserts each secret path is a regular
/// file, not group/world-accessible, and fails closed otherwise." Runs
/// BEFORE the bytes are read, at every secret read site
/// (`SigningKey::from_file_with`, `AdminToken::from_file`).
///
/// The hardened unit (§7.1) delivers the secrets as systemd credentials
/// (`LoadCredential=`); the service reads `$CREDENTIALS_DIRECTORY/<name>`.
/// Those entries are regular files, but systemd stages them 0444 inside a
/// root-owned, unit-scoped, read-only mount, so the 0600 mode rule is
/// waived there — the boundary is the mount, which no non-root caller and
/// no other unit can reach. The rule still applies to every secret path
/// OUTSIDE the credential mount (dev-mode paths, plain env-configured
/// paths), so a sloppy fixture cannot train the wrong habit.
///
/// `symlink_metadata` deliberately does NOT follow symlinks: a symlink on a
/// secret path is rejected even when its target would satisfy the checks
/// (systemd's LoadCredential staging presents regular files; if a future
/// systemd presents symlinks there, that is a deliberate revisit).
/// Stat failures fold into the existing per-file read variants via the
/// callers' mapping (an unreadable path is a read failure either way).
pub(crate) fn assert_secret_file(
    path: &Path,
    stat_error: impl Fn(String, String) -> SecretsError,
) -> Result<(), SecretsError> {
    let credentials_dir = std::env::var_os("CREDENTIALS_DIRECTORY");
    assert_secret_file_with(path, credentials_dir.as_deref(), stat_error)
}

fn assert_secret_file_with(
    path: &Path,
    credentials_dir: Option<&std::ffi::OsStr>,
    stat_error: impl Fn(String, String) -> SecretsError,
) -> Result<(), SecretsError> {
    let display = path.display().to_string();
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| stat_error(display.clone(), e.to_string()))?;
    if !meta.is_file() {
        return Err(SecretsError::SecretFileNotRegular(display));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !under_credentials_directory(path, credentials_dir)
            && meta.permissions().mode() & 0o077 != 0
        {
            return Err(SecretsError::SecretFilePermissions(display));
        }
    }
    Ok(())
}

/// Component-wise prefix test against the credential directories. systemd
/// sets `CREDENTIALS_DIRECTORY` to one or more colon-separated ABSOLUTE
/// directories; `Path::starts_with` compares whole components, so a sibling
/// directory (`…/dokumenq.service2`) can never pass, and a relative or empty
/// value in the variable is refused outright rather than guessed.
fn under_credentials_directory(path: &Path, credentials_dir: Option<&std::ffi::OsStr>) -> bool {
    credentials_dir
        .map(|dirs| {
            dirs.to_string_lossy()
                .split(':')
                .filter(|dir| !dir.is_empty() && Path::new(dir).is_absolute())
                .any(|dir| path.starts_with(dir))
        })
        .unwrap_or(false)
}

fn read_trimmed(path: &Path) -> Result<Vec<u8>, (String, String)> {
    std::fs::read(path)
        .map_err(|e| (path.display().to_string(), e.to_string()))
        .map(|mut bytes| {
            while bytes.last().is_some_and(|b| b.is_ascii_whitespace()) {
                bytes.pop();
            }
            bytes
        })
}

/// Admin bearer token, loaded from its 0600 file (§5.9). Comparisons are
/// constant-time over SHA-256 digests to avoid timing and length leaks.
/// The Debug impl is redacted on purpose.
#[derive(Clone)]
pub struct AdminToken(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminToken(<redacted>)")
    }
}

impl AdminToken {
    pub fn from_file(path: &Path) -> Result<Self, SecretsError> {
        // §5.9 fail-closed: regular-file + owner-only assertions precede the
        // read (the same contract the signing keys enforce).
        assert_secret_file(path, SecretsError::AdminTokenRead)?;
        let bytes = read_trimmed(path).map_err(|(p, e)| SecretsError::AdminTokenRead(p, e))?;
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, SecretsError> {
        if bytes.is_empty() {
            return Err(SecretsError::AdminTokenEmpty);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn matches(&self, presented: &str) -> bool {
        let expected = util::sha256_digest(&self.0);
        let actual = util::sha256_digest(presented.as_bytes());
        bool::from(expected.ct_eq(&actual))
    }

    /// Test/fixture helper: a synthetic token. Real tokens come from files.
    #[cfg(test)]
    pub fn synthetic(value: &str) -> Self {
        Self::from_bytes(value.as_bytes().to_vec()).expect("non-empty")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// §5.9 fixture: a Config whose secret paths live in a temp dir the
    /// test controls, so the assertion shapes (0600 regular file, 0644,
    /// symlink) can be exercised end-to-end through [`Secrets::load`].
    struct SecretFixture {
        dir: tempfile::TempDir,
        config: Config,
    }

    impl SecretFixture {
        /// Writes a secret file with the given mode (0600 = valid §5.9).
        /// Files land in the data root the config's secret paths point at.
        fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let path = self.dir.path().join("root").join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    impl SecretFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            let vars = HashMap::from([
                (ENV_NODE_ID, "n1".to_string()),
                (
                    ENV_SIGNING_SECRET_FILE,
                    root.join("signing.key").display().to_string(),
                ),
                (
                    ENV_ADMIN_TOKEN_FILE,
                    root.join("admin.token").display().to_string(),
                ),
                (ENV_BASE_URL, "https://dokumenq.ahaqqu.com".to_string()),
                (ENV_DATA_ROOT, root.display().to_string()),
            ]);
            let config = Config::load(lookup_from(&vars)).unwrap();
            Self { dir, config }
        }
    }

    #[cfg(unix)]
    #[test]
    fn secrets_load_from_regular_owner_only_files() {
        let fx = SecretFixture::new();
        fx.write("signing.key", &[0x5E; 32], 0o600);
        fx.write("admin.token", b"synthetic-admin-token-0123456789", 0o600);
        let secrets = Secrets::load(&fx.config).expect("0600 regular files pass §5.9");
        assert_eq!(secrets.signing_key.kid().len(), 8);
    }

    #[cfg(unix)]
    #[test]
    fn group_or_world_readable_secret_files_are_rejected() {
        let fx = SecretFixture::new();
        fx.write("signing.key", &[0x5E; 32], 0o600);
        // The admin token is the violated file (each shape pinned once; the
        // assertion is shared, so one surface proves the check runs).
        fx.write("admin.token", b"synthetic-admin-token-0123456789", 0o644);
        assert!(
            matches!(
                Secrets::load(&fx.config),
                Err(SecretsError::SecretFilePermissions(ref p)) if p.ends_with("admin.token")
            ),
            "§5.9: a 0644 secret must fail closed"
        );
        // 0644 on the signing key too (group-readable).
        fx.write("admin.token", b"synthetic-admin-token-0123456789", 0o600);
        fx.write("signing.key", &[0x5E; 32], 0o640);
        assert!(matches!(
            Secrets::load(&fx.config),
            Err(SecretsError::SecretFilePermissions(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_secret_files_are_rejected() {
        let mut fx = SecretFixture::new();
        fx.write("admin.token", b"synthetic-admin-token-0123456789", 0o600);
        // The target is a perfectly provisioned 0600 regular file — but the
        // CONFIGURED path is a symlink to it: §5.9 rejects the path without
        // following it, so a secret cannot be silently retargeted.
        let target = fx.write("real-signing.key", &[0x5E; 32], 0o600);
        let link = fx.dir.path().join("root").join("signing.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        fx.config.signing_secret_file = link.clone();
        assert!(
            matches!(
                Secrets::load(&fx.config),
                Err(SecretsError::SecretFileNotRegular(ref p)) if *p == link.display().to_string()
            ),
            "a symlinked secret path must fail closed even with a valid target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn missing_secret_files_fail_as_reads_not_assertions() {
        let fx = SecretFixture::new();
        fx.write("admin.token", b"synthetic-admin-token-0123456789", 0o600);
        // No signing key file at all: a stat failure folds into the read
        // variant (fail-closed either way, §5.9).
        assert!(matches!(
            Secrets::load(&fx.config),
            Err(SecretsError::SigningSecretRead(_, _))
        ));
    }

    fn lookup_from<'a>(
        map: &'a HashMap<&'static str, String>,
    ) -> impl Fn(&str) -> Option<String> + use<'a> {
        move |name| map.get(name).cloned()
    }

    fn required() -> HashMap<&'static str, String> {
        HashMap::from([
            (ENV_NODE_ID, "n1".to_string()),
            (
                ENV_SIGNING_SECRET_FILE,
                "/srv/dokumenq/config/secrets/signing.key".to_string(),
            ),
            (
                ENV_ADMIN_TOKEN_FILE,
                "/srv/dokumenq/config/secrets/admin.token".to_string(),
            ),
            (ENV_BASE_URL, "https://dokumenq.ahaqqu.com".to_string()),
        ])
    }

    #[test]
    fn applies_safe_defaults() {
        let cfg = Config::load(lookup_from(&required())).unwrap();
        assert_eq!(cfg.data_root, PathBuf::from(DEFAULT_DATA_ROOT));
        assert_eq!(
            cfg.registry_path,
            PathBuf::from(DEFAULT_DATA_ROOT)
                .join("config")
                .join("registry.json")
        );
        assert_eq!(cfg.listen_addr.to_string(), DEFAULT_LISTEN_ADDR);
        assert_eq!(cfg.max_upload_bytes_default, DEFAULT_MAX_UPLOAD_BYTES);
        assert_eq!(cfg.signed_url_ttl_max, TTL_MAX_HARD_CAP_SECS);
        assert_eq!(cfg.gc_grace_days, 30);
        assert_eq!(cfg.log_level, "info");
        assert_eq!(cfg.rate_limits.authorize_app_per_min, 60);
        assert_eq!(cfg.rate_limits.ip_per_min, 100);
        assert_eq!(cfg.rate_limits.upload_subject_per_min, 20);
        assert_eq!(cfg.rate_limits.buckets_max, DEFAULT_RATE_LIMIT_BUCKETS_MAX);
        assert_eq!(
            cfg.manifest_db_path(),
            PathBuf::from(DEFAULT_DATA_ROOT)
                .join("manifest")
                .join("dokumenq.db")
        );
    }

    #[test]
    fn fails_fast_listing_all_missing_required() {
        let err = Config::load(|_| None).unwrap_err();
        assert!(matches!(err, ConfigError::Missing(ref list)
            if list.contains(ENV_NODE_ID)
                && list.contains(ENV_SIGNING_SECRET_FILE)
                && list.contains(ENV_ADMIN_TOKEN_FILE)
                && list.contains(ENV_BASE_URL)));
    }

    #[test]
    fn rejects_ttl_cap_over_hard_limit() {
        let mut vars = required();
        vars.insert(ENV_TTL_MAX, "301".to_string());
        let err = Config::load(lookup_from(&vars)).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(ref m) if m.contains(ENV_TTL_MAX)));
    }

    #[test]
    fn rejects_invalid_base_url() {
        for bad in [
            "ftp://x.example",
            "https://u:p@x.example",
            "https://x.example/?q=1",
        ] {
            let mut vars = required();
            vars.insert(ENV_BASE_URL, bad.to_string());
            assert!(
                matches!(Config::load(lookup_from(&vars)), Err(ConfigError::Invalid(ref m)) if m.contains(ENV_BASE_URL)),
                "should reject {bad}"
            );
        }
    }

    #[test]
    fn normalizes_base_url_trailing_slash() {
        let mut vars = required();
        vars.insert(ENV_BASE_URL, "https://dokumenq.ahaqqu.com/".to_string());
        assert_eq!(
            Config::load(lookup_from(&vars)).unwrap().base_url,
            "https://dokumenq.ahaqqu.com"
        );
    }

    /// B6: a bogus log filter is a startup error listing the valid levels —
    /// never a silent fallback to the default.
    #[test]
    fn rejects_an_invalid_log_level_instead_of_falling_back() {
        for bad in ["bogus", "infO ", "foo=bar", ""] {
            let mut vars = required();
            vars.insert(ENV_LOG_LEVEL, bad.to_string());
            let err = Config::load(lookup_from(&vars)).unwrap_err();
            assert!(
                matches!(err, ConfigError::Invalid(ref m)
                    if m.contains(ENV_LOG_LEVEL)
                        && ["trace", "debug", "info", "warn", "error", "off"]
                            .iter()
                            .all(|l| m.contains(l))),
                "should reject {bad:?} with the valid levels listed"
            );
        }
    }

    #[test]
    fn accepts_valid_log_levels_and_directives() {
        for good in ["info", "INFO", "debug", "off", "dokumenq=debug,sqlx=warn"] {
            let mut vars = required();
            vars.insert(ENV_LOG_LEVEL, good.to_string());
            Config::load(lookup_from(&vars))
                .unwrap_or_else(|e| panic!("{good:?} should be a valid filter: {e}"));
        }
    }

    #[test]
    fn admin_token_match_is_exact() {
        let token = AdminToken::synthetic("synthetic-fixture-token-0123456789");
        assert!(token.matches("synthetic-fixture-token-0123456789"));
        assert!(!token.matches("synthetic-fixture-token-012345678"));
        assert!(!token.matches(""));
    }

    /// §7.3 fail-fast (R6-A1): a 0-day grace window silently disables the
    /// §9 Q6 undo window — every soft-deleted document (and its bytes)
    /// collectible the moment it exists — so 0 is a startup error naming the
    /// variable, exactly like the upload cap and the rate limits; 1 is the
    /// accepted minimum.
    #[test]
    fn rejects_a_zero_gc_grace_window() {
        let mut vars = required();
        vars.insert(ENV_GC_GRACE_DAYS, "0".to_string());
        let err = Config::load(lookup_from(&vars)).unwrap_err();
        assert!(
            matches!(err, ConfigError::Invalid(ref m) if m.contains(ENV_GC_GRACE_DAYS)),
            "should reject {ENV_GC_GRACE_DAYS}=0"
        );

        // Boundary: 1 day is accepted.
        let mut vars = required();
        vars.insert(ENV_GC_GRACE_DAYS, "1".to_string());
        assert_eq!(Config::load(lookup_from(&vars)).unwrap().gc_grace_days, 1);
    }

    /// §7.3 fail-fast: a rate limit of 0 would silently disable the limit,
    /// and absurd values are misconfigurations — both are startup errors
    /// naming the variable.
    #[test]
    fn rejects_invalid_rate_limits() {
        let cases: [(&'static str, [&'static str; 2]); 4] = [
            (ENV_RATE_LIMIT_AUTHORIZE_APP_PER_MIN, ["0", "1000001"]),
            (ENV_RATE_LIMIT_IP_PER_MIN, ["0", "1000001"]),
            (ENV_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN, ["0", "1000001"]),
            (ENV_RATE_LIMIT_BUCKETS_MAX, ["0", "1000001"]),
        ];
        for (name, bad_values) in cases {
            for bad in bad_values {
                let mut vars = required();
                vars.insert(name, bad.to_string());
                let err = Config::load(lookup_from(&vars)).unwrap_err();
                assert!(
                    matches!(err, ConfigError::Invalid(ref m) if m.contains(name)),
                    "should reject {name}={bad}"
                );
            }
        }

        // Boundary values are accepted.
        let mut vars = required();
        for (name, ok) in [
            (ENV_RATE_LIMIT_AUTHORIZE_APP_PER_MIN, "1"),
            (ENV_RATE_LIMIT_IP_PER_MIN, "1000000"),
            (ENV_RATE_LIMIT_UPLOAD_SUBJECT_PER_MIN, "1"),
            (ENV_RATE_LIMIT_BUCKETS_MAX, "1"),
        ] {
            vars.insert(name, ok.to_string());
        }
        let cfg = Config::load(lookup_from(&vars)).unwrap();
        assert_eq!(cfg.rate_limits.authorize_app_per_min, 1);
        assert_eq!(cfg.rate_limits.ip_per_min, 1_000_000);
        assert_eq!(cfg.rate_limits.upload_subject_per_min, 1);
        assert_eq!(cfg.rate_limits.buckets_max, 1);
    }

    /// §2.5.2/§7.3 defaults: admin listener on loopback :8081, M1 role,
    /// amendment-1 #6 cap alignment (10 MiB default under a 100 MiB
    /// ceiling), watermark at 90%.
    #[test]
    fn applies_listener_role_and_cap_defaults() {
        let cfg = Config::load(lookup_from(&required())).unwrap();
        assert_eq!(cfg.admin_listen_addr.to_string(), DEFAULT_ADMIN_LISTEN_ADDR);
        assert_eq!(cfg.role, Role::ControlData);
        assert_eq!(cfg.max_upload_bytes_default, 10 * 1024 * 1024);
        assert_eq!(cfg.max_upload_bytes_ceiling, 100 * 1024 * 1024);
        assert_eq!(cfg.disk_watermark_pct, 90);
        assert!(cfg.at_rest_attestation_file.is_none());
        assert!(!cfg.at_rest_attested());
    }

    /// §2.5.2: the admin listener is never proxied — a non-loopback bind is
    /// a startup error, not a runtime surprise.
    #[test]
    fn rejects_a_non_loopback_admin_listener() {
        let mut vars = required();
        vars.insert(ENV_ADMIN_LISTEN_ADDR, "0.0.0.0:8081".to_string());
        let err = Config::load(lookup_from(&vars)).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(ref m) if m.contains(ENV_ADMIN_LISTEN_ADDR)));
    }

    /// §2.5.1/§5.10 defaults: the trust policy is loopback-only (the unit
    /// bind's nginx is the sole proxy peer) and the header is the one the
    /// vhost overwrites.
    #[test]
    fn applies_client_ip_trust_defaults() {
        let cfg = Config::load(lookup_from(&required())).unwrap();
        assert!(
            cfg.client_ip
                .trusted_proxies
                .contains("127.0.0.1".parse().unwrap())
        );
        assert!(
            cfg.client_ip
                .trusted_proxies
                .contains("::1".parse().unwrap())
        );
        assert!(
            !cfg.client_ip
                .trusted_proxies
                .contains("10.0.0.1".parse().unwrap())
        );
        assert_eq!(cfg.client_ip.client_ip_header.as_str(), "x-forwarded-for");
    }

    /// The deployed vps env template's values parse: the widened loopback
    /// /8 and the mixed-case header spelling (header names are
    /// case-insensitive on the wire; the parse lowercases).
    #[test]
    fn accepts_the_deployed_trust_configuration() {
        let mut vars = required();
        vars.insert(ENV_TRUSTED_PROXY_CIDRS, "127.0.0.0/8".to_string());
        vars.insert(ENV_CLIENT_IP_HEADER, "X-Forwarded-For".to_string());
        let cfg = Config::load(lookup_from(&vars)).unwrap();
        assert!(
            cfg.client_ip
                .trusted_proxies
                .contains("127.0.0.99".parse().unwrap())
        );
        assert!(
            !cfg.client_ip
                .trusted_proxies
                .contains("10.0.0.1".parse().unwrap())
        );
        assert_eq!(cfg.client_ip.client_ip_header.as_str(), "x-forwarded-for");
    }

    /// §7.3 fail-fast: a malformed trust list or header name is a startup
    /// error naming the variable (never a silent fallback that would
    /// re-collapse every client into one peer-keyed bucket). An EMPTY list
    /// is the deliberate trust-nothing set — the header is never read.
    #[test]
    fn validates_the_client_ip_trust_configuration() {
        for (name, bad) in [
            (ENV_TRUSTED_PROXY_CIDRS, "10.0.0.7/24"),
            (ENV_CLIENT_IP_HEADER, "not a header"),
        ] {
            let mut vars = required();
            vars.insert(name, bad.to_string());
            let err = Config::load(lookup_from(&vars)).unwrap_err();
            assert!(
                matches!(err, ConfigError::Invalid(ref m) if m.contains(name)),
                "{name}={bad} must refuse"
            );
        }
        let mut vars = required();
        vars.insert(ENV_TRUSTED_PROXY_CIDRS, String::new());
        let cfg = Config::load(lookup_from(&vars)).unwrap();
        assert!(
            !cfg.client_ip
                .trusted_proxies
                .contains("127.0.0.1".parse().unwrap())
        );
    }

    /// §4.1/§7.3: `control`/`data` are M3 roles the M1 binary cannot honor —
    /// they fail fast instead of half-serving.
    #[test]
    fn rejects_m3_roles_and_unknown_values() {
        for bad in ["control", "data", "cluster", ""] {
            let mut vars = required();
            vars.insert(ENV_ROLE, bad.to_string());
            assert!(
                matches!(Config::load(lookup_from(&vars)), Err(ConfigError::Invalid(ref m)) if m.contains(ENV_ROLE)),
                "should reject role {bad:?}"
            );
        }
        let mut vars = required();
        vars.insert(ENV_ROLE, "control+data".to_string());
        assert_eq!(
            Config::load(lookup_from(&vars)).unwrap().role,
            Role::ControlData
        );
    }

    /// §7.5 fail-fast: watermark 0 would disable the full-disk 503 and 100
    /// would flip readiness at every request.
    #[test]
    fn rejects_an_out_of_range_disk_watermark() {
        for bad in ["0", "100", "101"] {
            let mut vars = required();
            vars.insert(ENV_DISK_WATERMARK_PCT, bad.to_string());
            assert!(
                matches!(Config::load(lookup_from(&vars)), Err(ConfigError::Invalid(ref m)) if m.contains(ENV_DISK_WATERMARK_PCT)),
                "should reject watermark {bad}"
            );
        }
        let mut vars = required();
        vars.insert(ENV_DISK_WATERMARK_PCT, "1".to_string());
        assert_eq!(
            Config::load(lookup_from(&vars)).unwrap().disk_watermark_pct,
            1
        );
    }

    /// Amendment 1 #6: the ceiling bounds the per-app override, so a default
    /// above the ceiling would make it meaningless.
    #[test]
    fn rejects_a_default_cap_above_the_ceiling() {
        let mut vars = required();
        vars.insert(ENV_MAX_UPLOAD_BYTES, (200 * 1024 * 1024).to_string());
        let err = Config::load(lookup_from(&vars)).unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(ref m)
                if m.contains(ENV_MAX_UPLOAD_BYTES) && m.contains(ENV_MAX_UPLOAD_BYTES_CEILING)));
    }

    /// §5.4: the identity-data gate keys on the attestation file's presence
    /// and readability (content is the vps automation's contract).
    #[test]
    fn at_rest_gate_requires_a_readable_attestation_file() {
        let dir = tempfile::tempdir().unwrap();
        let attestation = dir.path().join("luks.attest");
        let mut vars = required();
        vars.insert(
            ENV_AT_REST_ATTESTATION_FILE,
            attestation.display().to_string(),
        );
        let cfg = Config::load(lookup_from(&vars)).unwrap();
        assert!(!cfg.at_rest_attested(), "missing file is not attested");
        std::fs::write(&attestation, b"attested 2026-11-07").unwrap();
        assert!(cfg.at_rest_attested());
    }

    /// §5.9/§7.1: systemd stages LoadCredential entries 0444 inside a
    /// root-owned unit-scoped mount, so the 0600 rule is waived under
    /// `$CREDENTIALS_DIRECTORY` — the mount is the exposure boundary. The
    /// prod path (assert_secret_file) reads the env; these tests exercise
    /// the dir logic directly so no test mutates process state.
    fn cred_stat_error(what: String, detail: String) -> SecretsError {
        SecretsError::AdminTokenRead(what, detail)
    }

    #[cfg(unix)]
    #[test]
    fn credential_mount_files_pass_regardless_of_mode() {
        use std::os::unix::fs::PermissionsExt;
        let mount = tempfile::tempdir().unwrap();
        let path = mount.path().join("signing_key");
        std::fs::write(&path, [0x5E; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let creds = std::ffi::OsString::from(mount.path());
        assert_secret_file_with(&path, Some(&creds), cred_stat_error)
            .expect("0444 staged credential passes — the mount is the boundary");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_secret_file_with(&path, Some(&creds), cred_stat_error)
            .expect("0644 staged credential passes for the same reason");
    }

    #[cfg(unix)]
    #[test]
    fn mode_rule_still_applies_outside_the_credential_mount() {
        use std::os::unix::fs::PermissionsExt;
        let plain = tempfile::tempdir().unwrap();
        let mount = tempfile::tempdir().unwrap();
        let outside = plain.path().join("signing_key");
        std::fs::write(&outside, [0x5E; 32]).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).unwrap();
        let creds = std::ffi::OsString::from(mount.path());
        let err = assert_secret_file_with(&outside, Some(&creds), cred_stat_error)
            .expect_err("0644 outside the mount still fails closed");
        assert!(
            matches!(err, SecretsError::SecretFilePermissions(_)),
            "the error is the §5.9 mode refusal, got: {err}"
        );
    }

    #[test]
    fn credentials_directory_prefix_is_component_wise_and_strict() {
        let creds = std::ffi::OsString::from("/run/credentials/dokumenq.service");
        let inside = Path::new("/run/credentials/dokumenq.service/signing_key");
        let sibling = Path::new("/run/credentials/dokumenq.service2/signing_key");
        assert!(under_credentials_directory(inside, Some(&creds)));
        assert!(
            !under_credentials_directory(sibling, Some(&creds)),
            "a sibling directory is not the mount (component-wise, not string prefix)"
        );
        assert!(
            !under_credentials_directory(inside, None),
            "unset CREDENTIALS_DIRECTORY waives nothing"
        );
        let multi = std::ffi::OsString::from(
            "/run/credentials/a.service:/run/credentials/dokumenq.service",
        );
        assert!(
            under_credentials_directory(inside, Some(&multi)),
            "the colon-separated list form is honoured"
        );
        let relative = std::ffi::OsString::from("credentials/dokumenq.service");
        assert!(
            !under_credentials_directory(inside, Some(&relative)),
            "a relative value is refused outright, never prefix-guessed"
        );
    }
}
