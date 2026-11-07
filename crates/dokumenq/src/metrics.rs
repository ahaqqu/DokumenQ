//! Operational metrics (DESIGN.md §7.5): the §6 `/metrics` surface's data —
//! request counts/latency by surface, upload outcomes, 429s, bytes moved,
//! the `object_missing` corruption signal — plus the §7.3 disk watermark
//! monitor that turns a full disk into a clean 503 and a readiness flip
//! instead of a half-written object and a 500 storm.
//!
//! Counters are lock-free atomics on the request path; the gauges (disk,
//! manifest size, audit rows, snapshot age) are computed at scrape time by
//! the `/metrics` handler, so no background sampler burns CPU between
//! scrapes. Format: Prometheus text (§6 "Prometheus text"), scraped over
//! SSH/tailnet or a loopback-only scrape — the endpoint lives on the admin
//! listener and is never proxied (§2.5.2, §7.5).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// The request surfaces (§7.5 "request counts/latencies by surface").
/// Classified from the request path once per request by the request-id
/// middleware; `Other` covers everything that is not one of the named
/// surfaces (route misses included — they are requests too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricSurface {
    Authorize,
    Documents,
    Bytes,
    Admin,
    Health,
    Other,
}

impl MetricSurface {
    /// Classifies a request path onto its surface. The byte path matches the
    /// full `/v1/o/` prefix (including the fallback shapes); `/metrics` and
    /// `/v1/internal/` are the admin listener's surfaces.
    pub fn classify(path: &str) -> Self {
        if path.starts_with("/v1/authorize") {
            Self::Authorize
        } else if path.starts_with("/v1/documents") {
            Self::Documents
        } else if path.starts_with("/v1/o/") || path == "/v1/o" {
            Self::Bytes
        } else if path == "/metrics" || path.starts_with("/v1/internal") {
            Self::Admin
        } else if path == "/v1/healthz" || path == "/v1/readyz" {
            Self::Health
        } else {
            Self::Other
        }
    }

    /// Prometheus label value.
    pub fn label(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Documents => "documents",
            Self::Bytes => "bytes",
            Self::Admin => "admin",
            Self::Health => "health",
            Self::Other => "other",
        }
    }

    /// All surfaces in render order.
    pub const ALL: [MetricSurface; 6] = [
        MetricSurface::Authorize,
        MetricSurface::Documents,
        MetricSurface::Bytes,
        MetricSurface::Admin,
        MetricSurface::Health,
        MetricSurface::Other,
    ];
}

/// The fixed upload-reject reasons (§7.5 "upload success/reject reasons").
/// Anything else folds into `other`.
const UPLOAD_REJECT_REASONS: [&str; 8] = [
    "too_large",
    "quota_exceeded",
    "content_mismatch",
    "sha_mismatch",
    "unsupported_media_type",
    "conflict",
    "empty_body",
    "other",
];

/// Lock-free counters (§7.5). Every hot-path increment is a relaxed atomic;
/// gauges are scrape-time, not stored here.
#[derive(Default)]
pub struct Metrics {
    requests: [AtomicU64; 6],
    /// Cumulative request latency in microseconds per surface (`_sum` in the
    /// exposition; `_count` is `requests`). A mean is derivable without a
    /// histogram's memory; the §7.5 alerting (authorize p95) is an operator
    /// concern for M2 once a real scraper exists.
    latency_micros: [AtomicU64; 6],
    status_2xx: AtomicU64,
    status_4xx: AtomicU64,
    status_429: AtomicU64,
    status_5xx: AtomicU64,
    /// Bytes moved on the byte path only (signed PUT bodies in, signed GET
    /// bodies out) — counted where the exact size is known, never from
    /// Content-Length claims (§5.3: the length is a client claim).
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    uploads_ok: AtomicU64,
    uploads_rejected: [AtomicU64; UPLOAD_REJECT_REASONS.len()],
    /// A live manifest row whose bytes are gone (§3.1 corruption signal) —
    /// §7.5 alerts on ANY occurrence.
    object_missing: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// One request arrived on `surface`.
    pub fn request(&self, surface: MetricSurface) {
        self.requests[surface as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// One request completed on `surface` after `micros` microseconds.
    pub fn observe(&self, surface: MetricSurface, micros: u64) {
        self.latency_micros[surface as usize].fetch_add(micros, Ordering::Relaxed);
    }

    /// One response with `status` left the service.
    pub fn status(&self, status: axum::http::StatusCode) {
        let counter = match status.as_u16() {
            200..=299 => &self.status_2xx,
            429 => &self.status_429,
            400..=499 => &self.status_4xx,
            500..=599 => &self.status_5xx,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn bytes_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }

    pub fn bytes_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }

    pub fn upload_ok(&self) {
        self.uploads_ok.fetch_add(1, Ordering::Relaxed);
    }

    /// One upload rejected for `reason` — a reason outside the fixed list
    /// folds into `other` so the label set stays bounded (cardinality guard).
    pub fn upload_rejected(&self, reason: &str) {
        let idx = UPLOAD_REJECT_REASONS
            .iter()
            .position(|r| *r == reason)
            .unwrap_or(UPLOAD_REJECT_REASONS.len() - 1);
        self.uploads_rejected[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn object_missing(&self) {
        self.object_missing.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders the counter section of the §6 Prometheus text output (the
    /// gauges are scrape-time in the handler).
    pub fn render_counters(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# HELP dokumenq_requests_total Requests received by surface.\n");
        out.push_str("# TYPE dokumenq_requests_total counter\n");
        for surface in MetricSurface::ALL {
            out.push_str(&format!(
                "dokumenq_requests_total{{surface=\"{}\"}} {}\n",
                surface.label(),
                self.requests[surface as usize].load(Ordering::Relaxed),
            ));
        }
        out.push_str(
            "# HELP dokumenq_request_latency_seconds_sum Cumulative request latency per surface.\n",
        );
        out.push_str("# TYPE dokumenq_request_latency_seconds_sum counter\n");
        for surface in MetricSurface::ALL {
            let micros = self.latency_micros[surface as usize].load(Ordering::Relaxed);
            out.push_str(&format!(
                "dokumenq_request_latency_seconds_sum{{surface=\"{}\"}} {}\n",
                surface.label(),
                format_microseconds(micros),
            ));
        }
        out.push_str("# HELP dokumenq_response_status_total Responses by status class.\n");
        out.push_str("# TYPE dokumenq_response_status_total counter\n");
        for (class, counter) in [
            ("2xx", &self.status_2xx),
            ("4xx", &self.status_4xx),
            ("429", &self.status_429),
            ("5xx", &self.status_5xx),
        ] {
            out.push_str(&format!(
                "dokumenq_response_status_total{{class=\"{class}\"}} {}\n",
                counter.load(Ordering::Relaxed),
            ));
        }
        out.push_str("# HELP dokumenq_bytes_total Bytes moved on the signed byte path.\n");
        out.push_str("# TYPE dokumenq_bytes_total counter\n");
        out.push_str(&format!(
            "dokumenq_bytes_total{{direction=\"in\"}} {}\n",
            self.bytes_in.load(Ordering::Relaxed),
        ));
        out.push_str(&format!(
            "dokumenq_bytes_total{{direction=\"out\"}} {}\n",
            self.bytes_out.load(Ordering::Relaxed),
        ));
        out.push_str("# HELP dokumenq_uploads_total Upload outcomes by reason.\n");
        out.push_str("# TYPE dokumenq_uploads_total counter\n");
        out.push_str(&format!(
            "dokumenq_uploads_total{{outcome=\"ok\"}} {}\n",
            self.uploads_ok.load(Ordering::Relaxed),
        ));
        for (idx, reason) in UPLOAD_REJECT_REASONS.iter().enumerate() {
            let n = self.uploads_rejected[idx].load(Ordering::Relaxed);
            if n > 0 {
                out.push_str(&format!(
                    "dokumenq_uploads_total{{outcome=\"rejected\",reason=\"{reason}\"}} {n}\n",
                ));
            }
        }
        out.push_str(
            "# HELP dokumenq_object_missing_total Live manifest rows whose bytes are gone.\n",
        );
        out.push_str("# TYPE dokumenq_object_missing_total counter\n");
        out.push_str(&format!(
            "dokumenq_object_missing_total {}\n",
            self.object_missing.load(Ordering::Relaxed),
        ));
        out
    }
}

/// Seconds with 6 decimals — Prometheus values are floats.
fn format_microseconds(micros: u64) -> String {
    format!("{:.6}", micros as f64 / 1_000_000.0)
}

/// One disk-usage observation (§7.3 watermark, §7.5 gauges).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskUsage {
    /// Total filesystem bytes.
    pub total_bytes: u64,
    /// Bytes still available to the (unprivileged) service.
    pub free_bytes: u64,
    /// Used percentage, rounded to the nearest whole percent.
    pub used_pct: u32,
}

/// The §7.3 disk watermark monitor: `used_pct >= watermark_pct` flips
/// readiness and makes uploads answer 503 (§7.5 "the disk watermark makes a
/// full disk a clean 503 with an audit row, not a half-written object and a
/// 500 storm").
#[derive(Clone)]
pub struct DiskMonitor {
    data_root: PathBuf,
    /// The configured §7.3 watermark (readiness/`/metrics` report it).
    pub watermark_pct: u32,
    /// Test seam (integration tests construct [`crate::http::AppState`]
    /// directly and cannot control the real disk's usage): when set, this
    /// value is reported instead of a statvfs observation. Never set in
    /// production wiring.
    pub forced_used_pct: Option<u32>,
}

impl DiskMonitor {
    pub fn new(data_root: PathBuf, watermark_pct: u32) -> Self {
        Self {
            data_root,
            watermark_pct,
            forced_used_pct: None,
        }
    }

    /// Observes the data root's filesystem. `None` when the stat fails (the
    /// watermark cannot be judged — callers treat that as NOT exceeded so a
    /// transient stat failure does not 503 the service; readiness reports
    /// the blind spot instead).
    pub fn usage(&self) -> Option<DiskUsage> {
        if let Some(forced) = self.forced_used_pct {
            return Some(DiskUsage {
                total_bytes: 0,
                free_bytes: 0,
                used_pct: forced,
            });
        }
        let st = rustix::fs::statvfs(&self.data_root).ok()?;
        let block = st.f_frsize;
        let total = st.f_blocks.saturating_mul(block);
        let free = st.f_bavail.saturating_mul(block);
        if total == 0 {
            return None;
        }
        let used_pct = u32::try_from((total.saturating_sub(free) * 100 + total / 2) / total)
            .unwrap_or(u32::MAX);
        Some(DiskUsage {
            total_bytes: total,
            free_bytes: free,
            used_pct: used_pct.min(100),
        })
    }

    /// The §7.3 watermark decision: true when the observed used-% has reached
    /// the configured watermark. An unobservable disk is never "over the
    /// watermark" (see [`DiskMonitor::usage`]).
    pub fn exceeded(&self) -> bool {
        self.usage()
            .is_some_and(|usage| usage.used_pct >= self.watermark_pct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surfaces_classify_by_path_prefix() {
        assert_eq!(
            MetricSurface::classify("/v1/authorize"),
            MetricSurface::Authorize
        );
        assert_eq!(
            MetricSurface::classify("/v1/documents/abc"),
            MetricSurface::Documents
        );
        assert_eq!(MetricSurface::classify("/v1/o/doc1"), MetricSurface::Bytes);
        assert_eq!(MetricSurface::classify("/metrics"), MetricSurface::Admin);
        assert_eq!(
            MetricSurface::classify("/v1/internal/admin/apps"),
            MetricSurface::Admin
        );
        assert_eq!(
            MetricSurface::classify("/v1/healthz"),
            MetricSurface::Health
        );
        assert_eq!(MetricSurface::classify("/v1/readyz"), MetricSurface::Health);
        assert_eq!(MetricSurface::classify("/nothing"), MetricSurface::Other);
    }

    #[test]
    fn counters_render_and_fold_unknown_reject_reasons() {
        let m = Metrics::new();
        m.request(MetricSurface::Bytes);
        m.observe(MetricSurface::Bytes, 1_500_000);
        m.status(axum::http::StatusCode::OK);
        m.status(axum::http::StatusCode::TOO_MANY_REQUESTS);
        m.bytes_in(10);
        m.bytes_out(20);
        m.upload_ok();
        m.upload_rejected("quota_exceeded");
        m.upload_rejected("mystery_reason");
        m.object_missing();
        let text = m.render_counters();
        assert!(text.contains("dokumenq_requests_total{surface=\"bytes\"} 1"));
        assert!(text.contains("dokumenq_request_latency_seconds_sum{surface=\"bytes\"} 1.500000"));
        assert!(text.contains("dokumenq_response_status_total{class=\"429\"} 1"));
        assert!(text.contains("dokumenq_bytes_total{direction=\"in\"} 10"));
        assert!(text.contains("dokumenq_uploads_total{outcome=\"ok\"} 1"));
        assert!(text.contains("reason=\"quota_exceeded\"} 1"));
        assert!(
            text.contains("reason=\"other\"} 1"),
            "unknown reasons fold into other"
        );
        assert!(text.contains("dokumenq_object_missing_total 1"));
    }

    #[test]
    fn watermark_exceeded_matches_the_threshold() {
        let mut monitor = DiskMonitor::new(PathBuf::from("/tmp"), 90);
        monitor.forced_used_pct = Some(89);
        assert!(!monitor.exceeded());
        monitor.forced_used_pct = Some(90);
        assert!(monitor.exceeded(), "the watermark itself trips (§7.3)");
        monitor.forced_used_pct = Some(100);
        assert!(monitor.exceeded());
    }

    #[test]
    fn real_tempdir_observes_a_plausible_usage() {
        let dir = tempfile::tempdir().unwrap();
        let monitor = DiskMonitor::new(dir.path().to_path_buf(), 90);
        let usage = monitor.usage().expect("a real filesystem observes");
        assert!(usage.used_pct <= 100);
    }
}
