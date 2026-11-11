//! Client-IP trust policy (DESIGN.md §2.5.1, §5 invariant 10): which TCP
//! peer may speak for a client, and what address the service then believes
//! the client holds.
//!
//! The unit binds the public listener to loopback only (§7.1; the config
//! rejects a non-loopback admin bind and the deploy contract pins both
//! listeners), so every proxied request arrives with nginx as the TCP peer.
//! Keying the §5.7 limiter or the §5.5 audit rows on the peer alone would
//! collapse every client into one loopback identity — the aggregate ceiling
//! issue #10 retires. The resolution contract:
//!
//! - The TCP peer is the client address UNLESS the peer is inside
//!   `DOKUMENQ_TRUSTED_PROXY_CIDRS` (default `127.0.0.1/32,::1/128`: the
//!   loopback bind makes nginx the only possible trusted peer). A forwarding
//!   header read from any other peer is ignored — never trusted from the
//!   internet.
//! - A trusted peer's forwarding header (`DOKUMENQ_CLIENT_IP_HEADER`,
//!   default `X-Forwarded-For`) carries the client address in its LAST hop.
//!   The vhost OVERWRITES the header with `$remote_addr` (§7.4 — never
//!   `$proxy_add_x_forwarded_for`, whose leftmost element is
//!   attacker-controlled), so the single element the app ever sees is the
//!   true client; last-hop extraction also stays correct if a second trusted
//!   hop ever appends — to the same line or as a second header line (the
//!   resolver examines the LAST wire line, never the first).
//! - Anything else — untrusted peer, absent or empty header, non-UTF-8
//!   bytes, a last hop that is not a bare IP — resolves to the TCP peer.
//!   Nothing panics and nothing attacker-shaped becomes a limiter or audit
//!   key: the raw header is never stored, only a parsed [`IpAddr`], so an
//!   oversized or hostile header costs one failed parse.
//! - The resolved address feeds the §5.7 rate limiter and the §5.5 audit
//!   rows — never authorization (§5.10). The per-IP gate resolves it ONCE
//!   per request and parks it in the extensions as [`ResolvedClientIp`], so
//!   the limiter and the audit log key on the same address.

use std::net::{IpAddr, SocketAddr};

use axum::http::{HeaderMap, HeaderName};

use crate::config::{DEFAULT_CLIENT_IP_HEADER, DEFAULT_TRUSTED_PROXY_CIDRS};

/// One trusted-proxy network: an address plus the prefix length that is
/// significant for matching. `prefix` is validated ≤ the family's width at
/// parse time, so the shifts below cannot overflow.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedCidr {
    addr: IpAddr,
    prefix: u8,
}

impl TrustedCidr {
    /// Parses one comma element: a bare IP means the single host
    /// (`/32` for IPv4, `/128` for IPv6); `addr/prefix` requires the host
    /// bits beyond the prefix to be zero — `10.0.0.7/24` is refused rather
    /// than silently widened, because masking it to `10.0.0.0/24` would
    /// TRUST MORE addresses than the operator typed (the unsafe direction
    /// for a trust list; §7.3 fail-fast).
    fn parse(raw: &str) -> Result<Self, String> {
        let (addr_part, prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => {
                let prefix = prefix
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| format!("{raw}: prefix is not a number in 0..=128"))?;
                (addr.trim(), Some(prefix))
            }
            None => (raw.trim(), None), // a bare IP is the single host
        };
        let addr: IpAddr = addr_part
            .parse()
            .map_err(|_| format!("{raw}: not an IP address"))?;
        let width = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = prefix.unwrap_or(width);
        if prefix > width {
            return Err(format!("{raw}: prefix exceeds the family's {width} bits"));
        }
        // Host bits beyond the prefix must be zero (see doc above).
        let host_bits_set = match (addr, prefix) {
            (IpAddr::V4(a), p) if p < 32 => u32::from(a) & (u32::MAX >> p) != 0,
            (IpAddr::V4(..), _) => false,
            (IpAddr::V6(a), p) if p < 128 => u128::from(a) & (u128::MAX >> p) != 0,
            (IpAddr::V6(..), _) => false,
        };
        if host_bits_set {
            return Err(format!(
                "{raw}: host bits past /{prefix} are set — write the network address or a bare IP"
            ));
        }
        Ok(Self { addr, prefix })
    }

    /// `ip` is inside this network: same family, identical leading
    /// `prefix` bits. Compared through the network MASK, not a shift — a
    /// `/0` entry (shift by the full width) would panic; a mask of zero
    /// matches its whole family, which is what `/0` means.
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = v4_mask(self.prefix);
                mask & u32::from(net) == mask & u32::from(ip)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = v6_mask(self.prefix);
                mask & u128::from(net) == mask & u128::from(ip)
            }
            // A v4 entry never matches a v6 peer (and vice versa) — no
            // v4-mapped bridging on a trust boundary.
            _ => false,
        }
    }
}

/// The leading-`prefix`-bits network mask for IPv4 (0 for a `/0`).
fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// The leading-`prefix`-bits network mask for IPv6 (0 for a `/0`).
fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// The parsed `DOKUMENQ_TRUSTED_PROXY_CIDRS` list: the peers whose
/// forwarding header the service trusts (§5.10). Defaults to loopback only —
/// matching the unit's loopback-only public bind, where nginx is the sole
/// possible peer. An explicitly EMPTY list trusts no peer: every request is
/// keyed on its TCP peer and the forwarding header is never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxyCidrs {
    cidrs: Vec<TrustedCidr>,
}

impl Default for TrustedProxyCidrs {
    /// The §2.5.1 default: loopback only, the peers the unit's bind admits
    /// (`DEFAULT_TRUSTED_PROXY_CIDRS` is the single source of it). A
    /// derived default would be the EMPTY list — trust nothing — which is
    /// the operator's explicit choice, never a silent fallback.
    fn default() -> Self {
        Self::parse(DEFAULT_TRUSTED_PROXY_CIDRS).expect("the built-in default CIDR list parses")
    }
}

impl TrustedProxyCidrs {
    /// Parses the comma-separated CIDR list. Empty elements (a trailing
    /// comma, or the empty string) contribute nothing, so `""` parses to the
    /// deliberate trust-nothing set.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut cidrs = Vec::new();
        for entry in raw.split(',') {
            if entry.trim().is_empty() {
                continue;
            }
            cidrs.push(TrustedCidr::parse(entry).map_err(|e| format!("{entry}: {e}"))?);
        }
        Ok(Self { cidrs })
    }

    /// Whether `ip` is a peer this service trusts to speak for a client.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|cidr| cidr.contains(ip))
    }
}

/// The §2.5.1/§5.10 trust policy, parsed fail-fast at startup: which peers
/// may carry a forwarding header, and which header carries the client
/// address. Held on [`crate::config::Config`] and consulted by the §5.7
/// per-IP gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIpPolicy {
    /// Peers whose forwarding header is trusted (default: loopback only).
    pub trusted_proxies: TrustedProxyCidrs,
    /// The forwarding header carrying the client address (default:
    /// `X-Forwarded-For`, the header the vhost overwrites — §7.4).
    pub client_ip_header: HeaderName,
}

impl Default for ClientIpPolicy {
    fn default() -> Self {
        Self {
            trusted_proxies: TrustedProxyCidrs::default(),
            client_ip_header: HeaderName::from_static(DEFAULT_CLIENT_IP_HEADER),
        }
    }
}

impl ClientIpPolicy {
    /// Resolves the §2.5.1 client address for a request: the last hop of the
    /// configured forwarding header when the TCP peer is a trusted proxy and
    /// the header is well-formed, the TCP peer otherwise. Total — it never
    /// panics and never returns anything but an address (§5.10: the value
    /// feeds limiter keys and audit rows, so hostile input can only cost a
    /// fallback, never a crash or a poisoned bucket).
    pub fn resolve(&self, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
        // Untrusted peer: the TCP peer IS the client, whatever the request
        // claims (a direct internet client could otherwise mint itself any
        // bucket identity — the leftmost-XFF spoof §7.4 forbids).
        if !self.trusted_proxies.contains(peer.ip()) {
            return peer.ip();
        }
        // Trusted peer: absent header, non-UTF-8 bytes, or a last hop that
        // is not a bare IP all fall back to the peer. With the §7.4
        // overwrite contract none of these can arrive from nginx — they are
        // shapes only a direct loopback caller (a local operator, trusted by
        // definition) or config drift can produce.
        //
        // `get_all()` + back-of-iterator, not `get()`: `get` reads the FIRST
        // wire line when a peer sends the header repeatedly, and the contract
        // keys on the LAST hop — a second trusted hop appending its own line
        // must win over the first line.
        let Some(value) = headers.get_all(&self.client_ip_header).iter().next_back() else {
            return peer.ip();
        };
        let Ok(value) = value.to_str() else {
            return peer.ip();
        };
        value
            .rsplit(',')
            .next()
            .unwrap_or_default()
            .trim()
            .parse::<IpAddr>()
            .unwrap_or(peer.ip())
    }
}

/// Extension inserted by the §5.7 per-IP gate: the resolved §2.5.1 client
/// address for this request. It is the resolution's ONE downstream channel —
/// audit rows read it back (§5.5, [`crate::audit::RequestCtx::from_parts`])
/// instead of re-deriving from `ConnectInfo`, so the limiter and the audit
/// log key on the SAME address (§2.5.1: one resolution, two consumers).
/// Surfaces that never pass the gate — the admin listener above all (§2.5.2:
/// never proxied) — simply don't carry it, and audit the TCP peer, which IS
/// the client there.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolvedClientIp(pub(crate) IpAddr);

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn policy(cidrs: &str, header: &str) -> ClientIpPolicy {
        ClientIpPolicy {
            trusted_proxies: TrustedProxyCidrs::parse(cidrs).expect("test CIDRs parse"),
            client_ip_header: header.parse().expect("test header parses"),
        }
    }

    fn request(headers: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(
                name.parse::<HeaderName>().expect("test header name"),
                HeaderValue::from_str(value).expect("test header value"),
            );
        }
        map
    }

    fn peer(ip: &str) -> SocketAddr {
        format!("{ip}:4242").parse().expect("test peer")
    }

    /// The default policy trusts exactly the loopback pair, nothing else.
    #[test]
    fn default_policy_is_loopback_only() {
        let policy = ClientIpPolicy::default();
        assert!(
            policy
                .trusted_proxies
                .contains(IpAddr::from([127, 0, 0, 1]))
        );
        assert!(
            policy
                .trusted_proxies
                .contains("::1".parse::<IpAddr>().unwrap())
        );
        for untrusted in ["10.0.0.1", "8.8.8.8", "::ffff:127.0.0.1", "fe80::1"] {
            assert!(
                !policy
                    .trusted_proxies
                    .contains(untrusted.parse::<IpAddr>().unwrap()),
                "{untrusted} must not be trusted by the default policy"
            );
        }
    }

    /// CIDR width: a subnet entry matches any address inside it, host-bits
    /// entries match exactly, family mismatches never match, and a `/0`
    /// entry matches its whole family (the mask path must not shift-panic).
    #[test]
    fn cidr_matching_follows_prefix_widths() {
        let cidrs = TrustedProxyCidrs::parse("10.1.2.0/24,192.168.0.0/16,fd00::/8,127.0.0.1/32")
            .expect("list parses");
        for inside in ["10.1.2.7", "10.1.2.255", "192.168.44.1", "127.0.0.1"] {
            assert!(cidrs.contains(inside.parse().unwrap()), "{inside}");
        }
        for outside in ["10.1.3.1", "192.167.0.1", "127.0.0.2", "8.8.8.8"] {
            assert!(!cidrs.contains(outside.parse().unwrap()), "{outside}");
        }
        assert!(cidrs.contains("fd00::1".parse().unwrap()));
        assert!(cidrs.contains("fdff::1".parse().unwrap()));
        assert!(!cidrs.contains("fe00::1".parse().unwrap()));

        // /0 matches everything in its family and nothing in the other.
        let all_v4 = TrustedProxyCidrs::parse("0.0.0.0/0").expect("parses");
        assert!(all_v4.contains("203.0.113.7".parse().unwrap()));
        assert!(all_v4.contains("0.0.0.0".parse().unwrap()));
        assert!(!all_v4.contains("2001:db8::1".parse().unwrap()));
        let all_v6 = TrustedProxyCidrs::parse("::/0").expect("parses");
        assert!(all_v6.contains("2001:db8::1".parse().unwrap()));
        assert!(!all_v6.contains("203.0.113.7".parse().unwrap()));
    }

    /// A bare IP in the list means the single host (family-width prefix).
    #[test]
    fn bare_ips_are_single_host_cidrs() {
        let cidrs = TrustedProxyCidrs::parse("10.9.9.9,::2").expect("list parses");
        assert!(cidrs.contains("10.9.9.9".parse().unwrap()));
        assert!(!cidrs.contains("10.9.9.8".parse().unwrap()));
        assert!(cidrs.contains("::2".parse().unwrap()));
        assert!(!cidrs.contains("::3".parse().unwrap()));
    }

    /// Fail-fast parsing: host bits past the prefix, over-wide prefixes, and
    /// non-IP entries are refused with the offending text — a trust list
    /// never silently widens.
    #[test]
    fn malformed_cidr_entries_are_refused() {
        for bad in [
            "10.0.0.7/24",  // host bits set: masking would TRUST more
            "::1/8",        // host bits set on v6
            "10.0.0.1/33",  // prefix past the family width
            "10.0.0.1/33x", // not a number
            "not-an-ip/24", // not an address
            "10.0.0.1/",    // empty prefix
            "/24",          // empty address
        ] {
            assert!(TrustedProxyCidrs::parse(bad).is_err(), "{bad} must refuse");
        }
        // Zero prefixes are valid (match the whole family) and host bits
        // must be zero for them too.
        assert!(TrustedProxyCidrs::parse("0.0.0.0/0").is_ok());
        assert!(TrustedProxyCidrs::parse("10.0.0.1/0").is_err());
        assert!(TrustedProxyCidrs::parse("::/0").is_ok());
    }

    /// Empty and whitespace-only input parse to the trust-nothing set.
    #[test]
    fn empty_list_trusts_nothing() {
        let cidrs = TrustedProxyCidrs::parse("").unwrap();
        assert!(!cidrs.contains("127.0.0.1".parse().unwrap()));
        let cidrs = TrustedProxyCidrs::parse("  , ,").unwrap();
        assert!(!cidrs.contains("127.0.0.1".parse().unwrap()));
    }

    /// §2.5.1 happy path: a trusted loopback peer's overwritten
    /// X-Forwarded-For (exactly one element, `$remote_addr`) resolves to
    /// that client address — two clients behind the same proxy resolve to
    /// different addresses.
    #[test]
    fn trusted_peer_resolves_the_overwritten_header() {
        let policy = ClientIpPolicy::default();
        let proxy = peer("127.0.0.1");
        let headers = request(&[("x-forwarded-for", "203.0.113.7")]);
        assert_eq!(
            policy.resolve(&headers, proxy),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        let headers = request(&[("x-forwarded-for", "198.51.100.9")]);
        assert_eq!(
            policy.resolve(&headers, proxy),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
    }

    /// Last-hop extraction: multi-element shapes resolve to the RIGHTMOST
    /// element (the nearest trusted hop's view), never the attacker-
    /// controlled leftmost (§5.10: the leftmost element is never trusted).
    #[test]
    fn multi_element_header_resolves_the_last_hop() {
        let policy = ClientIpPolicy::default();
        let proxy = peer("127.0.0.1");
        let headers = request(&[("x-forwarded-for", "6.6.6.6, 198.51.100.9")]);
        assert_eq!(
            policy.resolve(&headers, proxy),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // IPv6 last hop parses too.
        let headers = request(&[("x-forwarded-for", "6.6.6.6, 2001:db8::1")]);
        assert_eq!(
            policy.resolve(&headers, proxy),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    /// Repeated header lines: a trusted peer that sends TWO XFF lines is
    /// keyed on the LAST line's last hop (`HeaderMap::get` would read the
    /// first line — a second trusted hop appending its own line must win,
    /// §2.5.1 keys on the last hop, not the first).
    #[test]
    fn repeated_header_lines_resolve_the_last_line() {
        let policy = ClientIpPolicy::default();
        let proxy = peer("127.0.0.1");
        let mut headers = HeaderMap::new();
        for value in ["6.6.6.6", "198.51.100.9"] {
            headers.append(
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_str(value).expect("test header value"),
            );
        }
        assert_eq!(
            policy.resolve(&headers, proxy),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // A garbage LAST line still falls back to the peer — the first
        // line never rescues it (the fallback shape is unchanged).
        let mut headers = HeaderMap::new();
        for value in ["6.6.6.6", "not-an-ip"] {
            headers.append(
                HeaderName::from_static("x-forwarded-for"),
                HeaderValue::from_str(value).expect("test header value"),
            );
        }
        assert_eq!(
            policy.resolve(&headers, proxy),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    /// An untrusted peer never gets header treatment — the spoofed header is
    /// ignored and the TCP peer is the client (§5.10: never trust raw XFF
    /// from the internet).
    #[test]
    fn untrusted_peer_ignores_the_header() {
        let policy = ClientIpPolicy::default();
        for spoofed in ["203.0.113.7", "6.6.6.6, 198.51.100.9", ""] {
            let headers = request(&[("x-forwarded-for", spoofed)]);
            assert_eq!(
                policy.resolve(&headers, peer("8.8.8.8")),
                "8.8.8.8".parse::<IpAddr>().unwrap(),
                "spoof {spoofed:?} must be ignored"
            );
        }
    }

    /// Absent, empty, whitespace, and malformed headers all fall back to the
    /// peer — no panic, no poisoned key, whatever the shape.
    #[test]
    fn absent_or_malformed_headers_fall_back_to_the_peer() {
        let policy = ClientIpPolicy::default();
        let proxy = peer("127.0.0.1");
        let fallback = "127.0.0.1".parse::<IpAddr>().unwrap();

        assert_eq!(policy.resolve(&request(&[]), proxy), fallback, "absent");
        for garbage in [
            "",
            "   ",
            ",",
            " , ",
            "not-an-ip",
            "1.2.3.4,",
            "1.2.3.4, ",
            "6.6.6.6, not-an-ip",
            "999.999.999.999",
        ] {
            let headers = request(&[("x-forwarded-for", garbage)]);
            assert_eq!(
                policy.resolve(&headers, proxy),
                fallback,
                "garbage {garbage:?} must fall back"
            );
        }
        // An oversized header is just a parse failure — the last element
        // cannot be an IP, so the peer wins and nothing huge is stored.
        let oversized = "a".repeat(64 * 1024);
        let headers = request(&[("x-forwarded-for", &oversized)]);
        assert_eq!(policy.resolve(&headers, proxy), fallback);
    }

    /// Non-UTF-8 header bytes (HeaderValue is byte-opaque) fall back — the
    /// resolver never panics on hostile bytes.
    #[test]
    fn non_utf8_header_bytes_fall_back() {
        let policy = ClientIpPolicy::default();
        let proxy = peer("127.0.0.1");
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_bytes(&[0xFF; 8]).expect("opaque bytes are a valid HeaderValue"),
        );
        assert_eq!(
            policy.resolve(&headers, proxy),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    /// The configured header name is honored (an operator pointing
    /// `DOKUMENQ_CLIENT_IP_HEADER` at a different header gets that header).
    #[test]
    fn configured_header_name_is_used() {
        let policy = policy(DEFAULT_TRUSTED_PROXY_CIDRS, "cf-connecting-ip");
        let proxy = peer("127.0.0.1");
        assert_eq!(
            policy.resolve(&request(&[("x-forwarded-for", "6.6.6.6")]), proxy),
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "the default header must be ignored under a different policy"
        );
        assert_eq!(
            policy.resolve(&request(&[("cf-connecting-ip", "203.0.113.7")]), proxy),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
    }

    /// A wider operator-configured trust list (the deployed env template's
    /// `127.0.0.0/8`) trusts the whole loopback network — matching what the
    /// vps contract ships.
    #[test]
    fn operator_cidr_widening_is_honored() {
        let policy = policy("127.0.0.0/8", "x-forwarded-for");
        let headers = request(&[("x-forwarded-for", "203.0.113.7")]);
        assert_eq!(
            policy.resolve(&headers, peer("127.0.0.99")),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
    }
}
