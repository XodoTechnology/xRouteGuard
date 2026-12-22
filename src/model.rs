use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Lifecycle status of a CA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaStatus {
    /// Created but not yet bootstrapped (no key/cert).
    Uninitialized,
    /// Bootstrap in progress.
    Bootstrapping,
    /// Waiting for a certificate from the parent.
    PendingParent,
    /// Fully operational.
    Active,
    /// Suspended (cert revoked / manual hold).
    Suspended,
}

impl CaStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CaStatus::Uninitialized => "uninitialized",
            CaStatus::Bootstrapping => "bootstrapping",
            CaStatus::PendingParent => "pending_parent",
            CaStatus::Active => "active",
            CaStatus::Suspended => "suspended",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "uninitialized" => CaStatus::Uninitialized,
            "bootstrapping" => CaStatus::Bootstrapping,
            "pending_parent" => CaStatus::PendingParent,
            "active" => CaStatus::Active,
            "suspended" => CaStatus::Suspended,
            _ => return None,
        })
    }
}

/// How this CA obtains its certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentKind {
    /// Self-signed trust anchor (own RPKI island).
    SelfSigned,
    /// Out-of-band exchange per RFC 8183 + RFC 6492 provisioning.
    Manual,
    /// Direct RFC 6492 provisioning against a service URI.
    Provisioning,
    /// Another CA on this same instance acts as parent.
    Local,
}

impl ParentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParentKind::SelfSigned => "self_signed",
            ParentKind::Manual => "manual",
            ParentKind::Provisioning => "provisioning",
            ParentKind::Local => "local",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "self_signed" => ParentKind::SelfSigned,
            "manual" => ParentKind::Manual,
            "provisioning" => ParentKind::Provisioning,
            "local" => ParentKind::Local,
            _ => return None,
        })
    }
}

/// A certificate authority on this instance.
#[derive(Clone, Debug)]
pub struct Ca {
    pub id: i64,
    pub handle: String,
    pub name: String,
    pub status: CaStatus,
    pub parent_kind: Option<ParentKind>,
    /// For `ParentKind::Local`, the parent CA's id.
    pub parent_ca_id: Option<i64>,
    /// Signing key row id.
    pub key_id: Option<i64>,
    /// Identity key row id (used in exchanges).
    pub id_key_id: Option<i64>,
    /// DER of the current CA certificate.
    pub cert_der: Option<Vec<u8>>,
    /// Resources certified by the current certificate (parsed display form).
    pub resources: Option<Resources>,
    /// Resources requested from the parent (for exchange flows).
    pub requested_resources: Option<Resources>,
    /// rsync-style base URI of this CA's repository directory.
    pub repo_rsync_base: String,
    /// https base URI of this CA's repository directory.
    pub repo_https_base: String,
    /// RRDP notification URI advertised in the cert.
    pub notify_uri: Option<String>,
    /// Current manifest serial number.
    pub manifest_number: i64,
    /// RRDP session id (uuid string).
    pub rrdp_session_id: Option<String>,
    /// RRDP serial counter.
    pub rrdp_serial: i64,
    /// RRDP serial of the latest published snapshot.
    pub rrdp_snapshot_serial: i64,
    /// RFC 8183 exchange state blob (JSON).
    pub exchange_state: Option<String>,
    /// Whether the repository needs republishing (durable dirty flag).
    pub dirty: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Ca {
    pub fn repo_dir_name(&self) -> &str {
        &self.handle
    }
}

/// A set of RPKI resources (AS numbers and IP prefixes).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Resources {
    /// AS number blocks, e.g. `"64500"` or `"64500-64510"`.
    #[serde(default)]
    pub asn: Vec<String>,
    /// IPv4 prefixes/ranges.
    #[serde(default)]
    pub ipv4: Vec<String>,
    /// IPv6 prefixes/ranges.
    #[serde(default)]
    pub ipv6: Vec<String>,
}

impl Resources {
    /// Everything (`0.0.0.0/0`, `::/0`, `AS0-AS4294967295`).
    pub fn all() -> Self {
        Resources {
            asn: vec!["0-4294967295".to_string()],
            ipv4: vec!["0.0.0.0/0".to_string()],
            ipv6: vec!["::/0".to_string()],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.asn.is_empty() && self.ipv4.is_empty() && self.ipv6.is_empty()
    }
}

/// One prefix entry inside a ROA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoaPrefix {
    /// `10.0.0.0/8` style prefix.
    pub prefix: String,
    /// Optional maxLength override.
    #[serde(default)]
    pub max_length: Option<u8>,
}

/// A Route Origin Authorization managed by a CA.
#[derive(Clone, Debug)]
pub struct Roa {
    pub id: i64,
    pub ca_id: i64,
    pub asn: u32,
    pub prefixes: Vec<RoaPrefix>,
    pub comment: String,
    /// Serial of the EE certificate embedded in the signed object
    /// (hex), recorded so it can be revoked on deletion.
    pub ee_serial: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// An ASPA (Autonomous System Provider Authorization, RFC 6493):
/// authorizes a customer AS to be reached via the listed provider ASes.
#[derive(Clone, Debug)]
pub struct Aspa {
    pub id: i64,
    pub ca_id: i64,
    /// The customer AS being authorized.
    pub customer_as: u32,
    /// Authorized upstream provider ASes (sorted, deduplicated).
    pub providers: Vec<u32>,
    pub comment: String,
    /// Serial of the EE certificate embedded in the signed object
    /// (hex), recorded so it can be revoked on deletion.
    pub ee_serial: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A BGP announcement observed for one of our resources.
#[derive(Clone, Debug)]
pub struct BgpAnnouncement {
    pub id: i64,
    pub ca_id: i64,
    pub prefix: String,
    pub as_path: String,
    pub origin_asn: u32,
    pub peer: String,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Last time a withdrawal for this prefix was observed (0 = never).
    pub last_withdrawn: i64,
    pub updates: i64,
}

/// A suggested ROA derived from BGP observations.
#[derive(Clone, Debug, Serialize)]
pub struct RoaSuggestion {
    pub prefix: String,
    pub asn: u32,
    pub max_length: Option<u8>,
    pub seen: i64,
    pub last_seen: i64,
    /// Whether an equivalent ROA already exists.
    pub covered: bool,
}

/// An audit log entry.
#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub ca_id: Option<i64>,
    pub user: String,
    pub action: String,
    pub details: String,
}

/// A local user account.
#[derive(Clone, Debug)]
pub struct UserAccount {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub created_at: i64,
}

/// An API token.
#[derive(Clone, Debug)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    /// `admin` or `user` — same roles as user accounts.
    pub role: String,
    pub created_at: i64,
    pub last_used: Option<i64>,
    /// First characters of the token, for display.
    pub prefix: String,
}

/// A published repository object (for RRDP diffing and inspection).
#[derive(Clone, Debug)]
pub struct RepoObject {
    pub ca_id: i64,
    /// Canonical rsync-style object URI.
    pub uri: String,
    /// Repository-relative file name, e.g. `roa-1.asa`.
    pub filename: String,
    /// Object kind: `ca`, `crl`, `roa`, `child_cert`, `manifest`.
    pub kind: String,
    /// SHA-256 of the content.
    pub content_hash: Vec<u8>,
    /// Raw content bytes.
    pub content: Vec<u8>,
    pub updated_at: i64,
}

/// A revoked end-entity / child certificate serial.
#[derive(Clone, Debug)]
pub struct RevokedCert {
    pub ca_id: i64,
    /// Hex-encoded serial.
    pub serial: String,
    pub revoked_at: i64,
    pub reason: String,
}

// ---------- helpers ----------

/// Parse `addr/len` into `(IpAddr, u8)`. Rejects prefixes with host bits
/// set — RPKI resources and ROA prefixes must be canonical network
/// addresses (e.g. `10.0.0.1/8` is invalid, `10.0.0.0/8` is not).
pub fn parse_prefix(s: &str) -> Result<(IpAddr, u8), String> {
    let (addr, len) = s
        .split_once('/')
        .ok_or_else(|| format!("invalid prefix {s:?}: missing '/'"))?;
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| format!("invalid address {addr:?}"))?;
    let len: u8 = len
        .parse()
        .map_err(|_| format!("invalid prefix length {len:?}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(format!("prefix length {len} too large for {addr}"));
    }
    if len == 0 {
        if !addr.is_unspecified() {
            return Err(format!("prefix {s:?} has host bits set"));
        }
    } else {
        let host_bits = max - len;
        let host_set = match addr {
            IpAddr::V4(v) => (u32::from(v) & ((1u32 << host_bits) - 1)) != 0,
            IpAddr::V6(v) => (u128::from(v) & ((1u128 << host_bits) - 1)) != 0,
        };
        if host_set {
            return Err(format!("prefix {s:?} has host bits set"));
        }
    }
    Ok((addr, len))
}

/// Parse an IP resource range `"a.b.c.d-e.f.g.h"` into `(min, max)` as
/// u128 values in the family's own width (IPv4 values occupy the low
/// 32 bits). Returns `None` on malformed input or family mismatch.
pub fn parse_ip_range_u128(s: &str, is_v6: bool) -> Option<(u128, u128)> {
    let (a, b) = s.split_once('-')?;
    let lo: IpAddr = a.trim().parse().ok()?;
    let hi: IpAddr = b.trim().parse().ok()?;
    let to_u128 = |ip: IpAddr| -> Option<u128> {
        match (ip, is_v6) {
            (IpAddr::V4(v), false) => Some(u32::from(v) as u128),
            (IpAddr::V6(v), true) => Some(u128::from(v)),
            _ => None,
        }
    };
    let (lo, hi) = (to_u128(lo)?, to_u128(hi)?);
    (lo <= hi).then_some((lo, hi))
}

/// Whether `s` is a syntactically valid IP resource of the given family:
/// either a canonical `addr/len` prefix or an `addr-addr` range.
pub fn valid_ip_resource(s: &str, is_v6: bool) -> bool {
    if let Ok((addr, _)) = parse_prefix(s) {
        return addr.is_ipv6() == is_v6;
    }
    parse_ip_range_u128(s, is_v6).is_some()
}

/// Expand any IP resource string (canonical prefix or address range)
/// into the minimal covering set of canonical `addr/len` CIDR strings.
/// Used to build server-side subscription filters, which only accept
/// CIDR notation.
pub fn expand_ip_resource(s: &str, is_v6: bool) -> Vec<String> {
    let s = s.trim();
    if let Ok((addr, len)) = parse_prefix(s) {
        return vec![format!("{addr}/{len}")];
    }
    let Some((min, max)) = parse_ip_range_u128(s, is_v6) else {
        return Vec::new();
    };
    let bits: u32 = if is_v6 { 128 } else { 32 };
    range_to_cidrs(min, max, bits)
        .into_iter()
        .map(|(net, len)| {
            if is_v6 {
                format!("{}/{}", std::net::Ipv6Addr::from(net), len)
            } else {
                format!("{}/{}", std::net::Ipv4Addr::from(net as u32), len)
            }
        })
        .collect()
}

/// Minimal CIDR cover of `[min, max]` in `bits`-wide address space.
/// Returns `(network_value, prefix_len)` pairs; values are left in the
/// low `bits` of the u128 (i.e. not shifted).
fn range_to_cidrs(mut cur: u128, max: u128, bits: u32) -> Vec<(u128, u8)> {
    // Only reachable for IPv6 ::/0 — everything else fits in u128 math.
    if cur == 0 && max == u128::MAX {
        return vec![(0, 0)];
    }
    let mut out = Vec::new();
    while cur <= max {
        // Largest aligned block starting at `cur`: bounded by cur's
        // trailing zeros (alignment) and the remaining range size.
        let lowbit = if cur == 0 {
            bits.min(127)
        } else {
            cur.trailing_zeros().min(bits).min(127)
        };
        let remaining = max - cur + 1;
        let mut host_bits = lowbit;
        while host_bits > 0 && (1u128 << host_bits) > remaining {
            host_bits -= 1;
        }
        let len = bits - host_bits;
        out.push((cur, len as u8));
        // `cur + block` can reach 2^128 for top-of-space v6 ranges —
        // that block is necessarily the last one, so stop instead of
        // overflowing (debug panic / release wrap → infinite loop).
        match cur.checked_add(1u128 << host_bits) {
            Some(next) => cur = next,
            None => break,
        }
    }
    out
}

/// Parse an AS number or AS range `"64500"` / `"64500-64510"`.
pub fn parse_as_range(s: &str) -> Result<(u32, u32), String> {
    if let Some((a, b)) = s.split_once('-') {
        let a: u32 = a.trim().parse().map_err(|_| format!("invalid AS {a:?}"))?;
        let b: u32 = b.trim().parse().map_err(|_| format!("invalid AS {b:?}"))?;
        if a > b {
            return Err(format!("AS range {s:?} is inverted"));
        }
        Ok((a, b))
    } else {
        let a: u32 = s.trim().parse().map_err(|_| format!("invalid AS {s:?}"))?;
        Ok((a, a))
    }
}

/// Validate a [`Resources`] set syntactically. IP entries may be
/// canonical prefixes or address ranges (both are encodable in
/// certificates); AS entries may be single ASNs or ranges.
pub fn validate_resources(r: &Resources) -> Result<(), String> {
    for s in &r.asn {
        parse_as_range(s)?;
    }
    for s in &r.ipv4 {
        if !valid_ip_resource(s, false) {
            return Err(format!("invalid IPv4 resource {s:?}"));
        }
    }
    for s in &r.ipv6 {
        if !valid_ip_resource(s, true) {
            return Err(format!("invalid IPv6 resource {s:?}"));
        }
    }
    Ok(())
}

/// Normalize an IpAddr+len into canonical prefix string.
pub fn prefix_string(addr: IpAddr, len: u8) -> String {
    format!("{addr}/{len}")
}

/// Now, in unix seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
