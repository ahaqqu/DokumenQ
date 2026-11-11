//! In-memory rate limiting (DESIGN.md §5.7, §7.3): token buckets on the
//! public surface. Single-node MVP — no external state (§5.7 sanctions no
//! Redis), buckets live and die with the process, which is restart-safe by
//! construction (§7.1: nothing in RAM matters).
//!
//! Surface, exactly as §5.7 lists it:
//! - `/v1/authorize`: per-app token bucket (default 60/min) **plus** a
//!   per-IP bucket. The per-IP check runs before authentication, so
//!   unauthenticated floods are throttled before they can write anything.
//! - Byte endpoints (`/v1/o/*`): per-IP bucket, checked before the
//!   signature gate.
//! - Signed PUT: per-subject upload bucket (default 20/min, matching
//!   RumaQ's vault), checked after the signature gate — the subject_tag
//!   only exists on a verified URL. The app-token upload
//!   (`PUT /v1/documents`, §6) draws the same bucket kind: keyed on
//!   `(app_id, subject_tag)`, one per-subject budget across BOTH upload
//!   paths within an app — subjects are app-owned opaque strings (§1), so
//!   the same string in two apps is two subjects and must not share a
//!   budget (R5-A3: a global tag key would let one tenant throttle
//!   another through a guessable identifier).
//! - Documents CRUD: the same pre-auth per-IP bucket. §5.7 does not name
//!   this surface, but R2-A4 (issue #5) is exactly its unbounded
//!   reject-audit growth per unauthenticated request; bounded audit is the
//!   point of this slice, so the surface gets the same gate.
//!
//! NOT limited (§5.7 does not list them): `/v1/healthz` (monitoring must
//! never 429) and `/v1/internal/*` (private-interface + admin-token gated,
//! §5.8/§6).
//!
//! A tripped bucket answers a typed 429 with `Retry-After` and writes **no
//! audit rows** (R2-A4: reject-audit rows were unbounded per unauthenticated
//! request; the limiter is what bounds them — §5.5 rows are reserved for
//! requests that got past their surface gate).
//!
//! Memory: tracked buckets are capped (LRU, `DOKUMENQ_RATE_LIMIT_BUCKETS_MAX`,
//! §7.3). An IP flood of distinct keys (or a shared proxy rotating them)
//! evicts the coldest bucket instead of ballooning the heap; a fresh victim
//! simply restarts with a full bucket — the limiter stays correct, it just
//! forgets cold keys.
//!
//! Client-IP keying behind the proxy (§2.5.1, §5.10): the unit binds the
//! public listener to loopback, so the ConnectInfo peer is the nginx hop —
//! keying on it alone would be ONE aggregate bucket per surface for all
//! clients. [`gate_ip`] therefore resolves the client address first, under
//! the [`crate::client_ip`] trust policy: when the peer is inside
//! `DOKUMENQ_TRUSTED_PROXY_CIDRS` (default loopback only) the LAST hop of
//! `DOKUMENQ_CLIENT_IP_HEADER` (default `X-Forwarded-For`) is the client —
//! the vhost overwrites the header with `$remote_addr` (§7.4), so nothing
//! client-supplied survives. An absent, empty, non-UTF-8 or malformed
//! header, or an untrusted peer, falls back to the peer address: nothing
//! panics, and only a parsed IP ever becomes a bucket key. The ONE
//! resolution feeds both this limiter and the §5.5 audit rows (parked in
//! the request extensions as [`crate::client_ip::ResolvedClientIp`]).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};

use crate::config::RateLimitConfig;
use crate::error::ApiError;
use crate::http::AppState;
use crate::util;

/// Which per-IP surface a request hit. Each surface carries its own bucket
/// set: §5.7 states the per-IP rule per surface, and heavy traffic on one
/// surface must never starve another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Surface {
    /// `POST /v1/authorize` (the per-IP half of the authorize rule).
    Authorize,
    /// `/v1/documents*` (app-token CRUD; the R2-A4 closure).
    Documents,
    /// `/v1/o/*` signed-URL byte endpoints.
    Bytes,
}

/// One key in the bucket map. Variants are the §5.7 bucket kinds; the inner
/// strings are the bucket identity within its kind (peer IP, `app_id`,
/// `(app_id, subject_tag)`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BucketKey {
    Ip(Surface, String),
    AuthorizeApp(String),
    /// Per-subject upload budget, scoped by app: subjects are app-owned
    /// opaque strings (§1), so the tag alone would couple tenants whose
    /// subjects coincide (R5-A3).
    UploadSubject(String, String),
}

/// Token bucket (§5.7): `capacity` tokens of burst, refilling continuously
/// at `refill_per_sec`. Time is handed in by the caller (unix seconds) so
/// behavior is deterministic under test; a backward clock step refills
/// nothing (elapsed clamped at zero) and never goes negative.
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: i64,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: i64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last: now,
        }
    }

    /// Consumes one token, or reports in how many seconds the next one
    /// arrives (≥ 1 — a sub-second hint invites immediate-retry storms).
    /// `refill_per_sec` is always > 0 (config validation floors per-minute
    /// rates at 1), so the division cannot divide by zero.
    fn take(&mut self, now: i64) -> Result<(), u64> {
        let elapsed = (now - self.last).max(0);
        if elapsed > 0 {
            self.tokens = (self.tokens + elapsed as f64 * self.refill_per_sec).min(self.capacity);
            self.last = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            // Epsilon-corrected ceil so an exact fraction (rate 2/min → the
            // next token in exactly 30 s) is not pushed up by f64
            // representation error.
            let wait = (((1.0 - self.tokens) / self.refill_per_sec) - 1e-9).ceil();
            Err(wait.max(1.0) as u64)
        }
    }
}

/// How far the recency queue may outrun the live map before it is
/// compacted (relative to the *live* map: a small warm key set must not
/// accumulate a queue entry per request — R4-A1).
const LRU_QUEUE_STALENESS: usize = 4;
const LRU_QUEUE_MIN_SLACK: usize = 16;

/// Bounded bucket map: `HashMap` plus a monotonic-generation LRU order
/// queue. Touching a key restamps its generation and appends to the queue;
/// overflow eviction pops the queue, skipping stale stamps, until the map
/// fits its cap. Amortized O(1) per operation, no dependencies — the LRU is
/// ~80 lines, which stays in-repo rather than adding a crate to a security
/// slice (supply-chain surface counts too).
#[derive(Debug)]
struct LruBuckets {
    map: HashMap<BucketKey, (u64, TokenBucket)>,
    order: VecDeque<(BucketKey, u64)>,
    stamp: u64,
    max: usize,
}

impl LruBuckets {
    fn new(max: u32) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            stamp: 0,
            max: (max as usize).max(1),
        }
    }

    /// Consumes one token from `key`'s bucket, creating it (full) when
    /// absent. Burst capacity is the per-minute rate (one minute's worth),
    /// the §7.3 default; refill is the rate spread over the minute.
    fn take(&mut self, key: &BucketKey, now: i64, per_min: u32) -> Result<(), u64> {
        let capacity = f64::from(per_min);
        let refill_per_sec = capacity / 60.0;
        if !self.touch(key) {
            let stamp = self.next_stamp();
            self.order.push_back((key.clone(), stamp));
            self.map.insert(
                key.clone(),
                (stamp, TokenBucket::new(capacity, refill_per_sec, now)),
            );
            self.evict_overflow();
        }
        // R4-A1: the warm path grows the recency queue by one entry per
        // request — compaction must run here too, not only on the insert
        // path, or a warm key set (e.g. the single loopback peer behind
        // nginx) leaks the queue one entry per request until OOM.
        self.compact_order();
        let (_, bucket) = self
            .map
            .get_mut(key)
            .expect("bucket was just touched or inserted");
        bucket.take(now)
    }

    /// Marks `key` most-recently-used; returns false when it is not tracked.
    fn touch(&mut self, key: &BucketKey) -> bool {
        let stamp = self.next_stamp();
        match self.map.get_mut(key) {
            Some(entry) => {
                entry.0 = stamp;
                self.order.push_back((key.clone(), stamp));
                true
            }
            None => false,
        }
    }

    fn next_stamp(&mut self) -> u64 {
        self.stamp = self.stamp.wrapping_add(1);
        self.stamp
    }

    /// Evicts least-recently-used buckets while over the cap (the memory
    /// guard), then compacts the queue. The just-touched bucket is the
    /// queue's tail and is never the victim while `max >= 1`.
    fn evict_overflow(&mut self) {
        while self.map.len() > self.max {
            match self.order.pop_front() {
                Some((key, queued_stamp)) => {
                    if self
                        .map
                        .get(&key)
                        .is_some_and(|(live_stamp, _)| *live_stamp == queued_stamp)
                    {
                        self.map.remove(&key);
                    }
                }
                None => break,
            }
        }
        self.compact_order();
    }

    /// Prunes stale stamps from the recency queue once it outruns the
    /// *live* map (R4-A1). Amortized O(1): each compaction scans at most
    /// `k × map.len() + slack` entries and cannot run again until the
    /// queue has regrown past the threshold.
    fn compact_order(&mut self) {
        if self.order.len() <= LRU_QUEUE_STALENESS * self.map.len() + LRU_QUEUE_MIN_SLACK {
            return;
        }
        let map = &self.map;
        self.order.retain(|(key, queued_stamp)| {
            map.get(key)
                .is_some_and(|(live_stamp, _)| *live_stamp == *queued_stamp)
        });
    }

    /// Test seam: how many buckets are currently tracked.
    #[cfg(test)]
    fn tracked_len(&self) -> usize {
        self.map.len()
    }
}

/// The §5.7 limiter shared through [`crate::http::AppState`]. Locks are held
/// only for bucket arithmetic; a poisoned mutex is recovered from (a limiter
/// must stay up — its state is plain counters, and a panic can leave at
/// worst a stale stamp).
pub struct RateLimiter {
    limits: RateLimitConfig,
    buckets: Mutex<LruBuckets>,
}

impl RateLimiter {
    pub fn new(limits: RateLimitConfig) -> Self {
        Self {
            limits,
            buckets: Mutex::new(LruBuckets::new(limits.buckets_max)),
        }
    }

    fn take(&self, key: BucketKey, per_min: u32, now: i64) -> Result<(), u64> {
        let mut buckets = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        buckets.take(&key, now, per_min)
    }

    /// §5.7 per-IP bucket for a surface. Checked before authentication on
    /// every gated surface, so unauthenticated floods are throttled before
    /// they can write reject-audit rows (R2-A4).
    pub(crate) fn check_ip(&self, surface: Surface, ip: &str, now: i64) -> Result<(), u64> {
        self.take(
            BucketKey::Ip(surface, ip.to_string()),
            self.limits.ip_per_min,
            now,
        )
    }

    /// §5.7 per-app `/v1/authorize` bucket (default 60/min). Checked after
    /// authentication — the app identity is the key.
    pub(crate) fn check_authorize_app(&self, app_id: &str, now: i64) -> Result<(), u64> {
        self.take(
            BucketKey::AuthorizeApp(app_id.to_string()),
            self.limits.authorize_app_per_min,
            now,
        )
    }

    /// §5.7 per-subject upload bucket (default 20/min, matching RumaQ's
    /// vault), shared by the signed PUT path (checked after the signature
    /// gate — the verified `subject_tag` is the key) and the app-token
    /// upload (checked after the subject is verified). Keyed on
    /// `(app_id, subject_tag)`: one per-subject budget across BOTH upload
    /// paths within an app, never across apps (R5-A3).
    pub(crate) fn check_upload_subject(
        &self,
        app_id: &str,
        subject_tag: &str,
        now: i64,
    ) -> Result<(), u64> {
        self.take(
            BucketKey::UploadSubject(app_id.to_string(), subject_tag.to_string()),
            self.limits.upload_subject_per_min,
            now,
        )
    }
}

/// The per-IP gate shared by every HTTP surface (R4-B1): resolve the §2.5.1
/// client address from the ConnectInfo peer plus the trusted-proxy
/// forwarding header ([`crate::client_ip`]), consume that surface's §5.7
/// per-IP bucket under it, and park the resolution in the request
/// extensions ([`crate::client_ip::ResolvedClientIp`]). The extension is
/// the resolution's ONE downstream channel: audit rows read it back through
/// [`crate::audit::RequestCtx::from_parts`] and so key on the SAME address
/// the bucket did. A tripped bucket answers
/// the typed 429 with Retry-After and writes NO audit row (R2-A4) — this
/// function is the one place that policy lives. The rejection rides boxed
/// (`Response` is a large type and this is a free function, not a trait
/// method with a fixed signature).
pub(crate) async fn gate_ip(
    parts: &mut Parts,
    state: &Arc<AppState>,
    surface: Surface,
) -> Result<(), Box<Response>> {
    let ConnectInfo(addr) = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
        .await
        .map_err(|_| Box::new(ApiError::Internal("missing peer address".into()).into_response()))?;
    let ip = state.config.client_ip.resolve(&parts.headers, addr);
    parts
        .extensions
        .insert(crate::client_ip::ResolvedClientIp(ip));
    state
        .limiter
        .check_ip(surface, &ip.to_string(), util::unix_now())
        .map_err(|retry_after| Box::new(ApiError::TooManyRequests(retry_after).into_response()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_limiter(
        authorize_app_per_min: u32,
        ip_per_min: u32,
        upload_subject_per_min: u32,
        max: u32,
    ) -> RateLimiter {
        RateLimiter::new(RateLimitConfig {
            authorize_app_per_min,
            ip_per_min,
            upload_subject_per_min,
            buckets_max: max,
        })
    }

    /// A full bucket drains, then refills one token per period (§5.7
    /// token-bucket semantics).
    #[test]
    fn token_bucket_drains_then_refills_over_time() {
        let mut bucket = TokenBucket::new(2.0, 0.5, 100);
        assert_eq!(bucket.take(100), Ok(()));
        assert_eq!(bucket.take(100), Ok(()));
        // Empty at t=100: the next token (0.5/s) arrives at t=102.
        assert_eq!(bucket.take(100), Err(2));
        assert_eq!(bucket.take(101), Err(1));
        assert_eq!(bucket.take(102), Ok(()));
        assert_eq!(bucket.take(102), Err(2));
    }

    /// Burst never exceeds capacity, and elapsed time is clamped at zero so
    /// a backward clock step (NTP correction) refills nothing.
    #[test]
    fn token_bucket_caps_burst_and_ignores_backward_clock() {
        let mut bucket = TokenBucket::new(3.0, 10.0, 100);
        for _ in 0..3 {
            assert_eq!(bucket.take(100), Ok(()));
        }
        // A year-long forward jump refills at most the capacity…
        assert_eq!(bucket.take(100 + 86_400 * 365), Ok(()));
        assert_eq!(bucket.take(100 + 86_400 * 365), Ok(()));
        assert_eq!(bucket.take(100 + 86_400 * 365), Ok(()));
        assert_eq!(bucket.take(100 + 86_400 * 365), Err(1));
        // …and a backward step refills nothing.
        assert_eq!(bucket.take(100), Err(1));
    }

    /// §5.7 isolation: exhausting one surface's per-IP bucket leaves the
    /// other surfaces, other apps, and other subjects untouched.
    #[test]
    fn buckets_are_isolated_across_surfaces_apps_and_subjects() {
        let limiter = new_limiter(60, 2, 20, 1024);
        let now = 1_700_000_000;
        // Byte surface: IP A burns its 2-token bucket.
        assert_eq!(limiter.check_ip(Surface::Bytes, "10.0.0.1", now), Ok(()));
        assert_eq!(limiter.check_ip(Surface::Bytes, "10.0.0.1", now), Ok(()));
        assert!(limiter.check_ip(Surface::Bytes, "10.0.0.1", now).is_err());

        // IP B unaffected (per-IP isolation).
        assert_eq!(limiter.check_ip(Surface::Bytes, "10.0.0.2", now), Ok(()));
        // Same IP, different surfaces unaffected (surface isolation).
        assert_eq!(
            limiter.check_ip(Surface::Authorize, "10.0.0.1", now),
            Ok(())
        );
        assert_eq!(
            limiter.check_ip(Surface::Documents, "10.0.0.1", now),
            Ok(())
        );

        // Per-app isolation.
        let limiter = new_limiter(1, 100, 20, 1024);
        assert_eq!(limiter.check_authorize_app("app_a", now), Ok(()));
        assert!(limiter.check_authorize_app("app_a", now).is_err());
        assert_eq!(limiter.check_authorize_app("app_b", now), Ok(()));

        // Per-subject isolation, and the subject bucket is distinct from the
        // authorize-app bucket even for identical strings.
        let limiter = new_limiter(100, 100, 1, 1024);
        assert_eq!(limiter.check_upload_subject("app_a", "tag1", now), Ok(()));
        assert!(limiter.check_upload_subject("app_a", "tag1", now).is_err());
        assert_eq!(limiter.check_upload_subject("app_a", "tag2", now), Ok(()));
        assert_eq!(limiter.check_authorize_app("tag1", now), Ok(()));

        // R5-A3: the per-subject budget is app-scoped — the same subject
        // string in another app draws its OWN bucket (no cross-tenant
        // interference through a guessable subject).
        assert_eq!(limiter.check_upload_subject("app_b", "tag1", now), Ok(()));
        assert!(limiter.check_upload_subject("app_b", "tag1", now).is_err());
    }

    /// The tracked-bucket set is capped: flooding distinct keys evicts the
    /// coldest bucket instead of ballooning memory, and the victim restarts
    /// with a fresh (full) bucket.
    #[test]
    fn lru_cap_evicts_the_coldest_bucket() {
        let limiter = new_limiter(100, 100, 100, 2);
        let now = 1_700_000_000;
        let ip = |n: u8| format!("10.0.0.{n}");

        assert_eq!(limiter.check_ip(Surface::Bytes, &ip(1), now), Ok(()));
        assert_eq!(limiter.check_ip(Surface::Bytes, &ip(2), now), Ok(()));
        assert_eq!(limiter.buckets.lock().unwrap().tracked_len(), 2);

        // A third key evicts the coldest (ip(1)).
        assert_eq!(limiter.check_ip(Surface::Bytes, &ip(3), now), Ok(()));
        assert_eq!(limiter.buckets.lock().unwrap().tracked_len(), 2);
        assert!(
            !limiter
                .buckets
                .lock()
                .unwrap()
                .map
                .contains_key(&BucketKey::Ip(Surface::Bytes, ip(1)))
        );

        // The evicted bucket restarts fresh: ip(1) gets a full budget again.
        assert_eq!(limiter.check_ip(Surface::Bytes, &ip(1), now), Ok(()));

        // A flood of distinct keys never exceeds the cap.
        for n in 0..64u8 {
            let _ = limiter.check_ip(Surface::Bytes, &ip(n), now);
        }
        assert_eq!(limiter.buckets.lock().unwrap().tracked_len(), 2);
    }

    /// Re-touching a hot bucket keeps it tracked: eviction follows
    /// least-recent *use*, not insertion order.
    #[test]
    fn lru_keeps_hot_buckets_over_merely_old_ones() {
        let limiter = new_limiter(100, 100, 100, 2);
        let now = 1_700_000_000;
        let bytes_ip = |s: &str| BucketKey::Ip(Surface::Bytes, s.to_string());

        // A is old but hot (re-touched last); B is the coldest when C lands.
        let _ = limiter.check_ip(Surface::Bytes, "10.0.0.1", now);
        let _ = limiter.check_ip(Surface::Bytes, "10.0.0.2", now);
        let _ = limiter.check_ip(Surface::Bytes, "10.0.0.1", now);
        let _ = limiter.check_ip(Surface::Bytes, "10.0.0.3", now);

        let buckets = limiter.buckets.lock().unwrap();
        assert!(buckets.map.contains_key(&bytes_ip("10.0.0.1")));
        assert!(buckets.map.contains_key(&bytes_ip("10.0.0.3")));
        assert!(!buckets.map.contains_key(&bytes_ip("10.0.0.2")));
    }

    /// R4-A1: the warm path (touch on a tracked key) used to append one
    /// recency-queue entry per request with no compaction in sight — a
    /// warm key set (the single loopback peer behind nginx, say) leaked
    /// the queue until OOM. N same-key requests must keep the queue
    /// amortized-bounded relative to the live map, and the map stable.
    #[test]
    fn touch_path_keeps_the_recency_queue_bounded() {
        let limiter = new_limiter(100, 100, 100, 1);
        let now = 1_700_000_000;

        for _ in 0..50_000 {
            let _ = limiter.check_ip(Surface::Bytes, "10.0.0.1", now);
        }

        let buckets = limiter.buckets.lock().unwrap();
        assert_eq!(buckets.map.len(), 1, "warm key set: the map stays stable");
        assert!(
            buckets.order.len() <= LRU_QUEUE_STALENESS * buckets.map.len() + LRU_QUEUE_MIN_SLACK,
            "queue must stay amortized-bounded, got {} entries for {} live keys",
            buckets.order.len(),
            buckets.map.len()
        );
    }

    /// R4-A1 companion: a *mixed* workload (distinct keys flooding past
    /// the cap, then sustained warm traffic) keeps both structures bounded
    /// at the same time.
    #[test]
    fn mixed_flood_then_warm_traffic_stays_bounded() {
        let limiter = new_limiter(100, 100, 100, 8);
        let now = 1_700_000_000;

        for n in 0..256u16 {
            let ip = format!("10.0.{:02}.1", n & 0xFF);
            let _ = limiter.check_ip(Surface::Bytes, &ip, now);
        }
        for _ in 0..20_000 {
            let _ = limiter.check_ip(Surface::Bytes, "10.0.0.1", now);
        }

        let buckets = limiter.buckets.lock().unwrap();
        assert_eq!(buckets.map.len(), 8, "map holds at the cap");
        assert!(
            buckets.order.len() <= LRU_QUEUE_STALENESS * buckets.map.len() + LRU_QUEUE_MIN_SLACK,
            "queue bounded: got {} for {} live keys",
            buckets.order.len(),
            buckets.map.len()
        );
    }
}
