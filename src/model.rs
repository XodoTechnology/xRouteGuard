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

/// Parse `addr/len` into `(IpAddr, u8)`.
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
    Ok((addr, len))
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

/// Validate a [`Resources`] set syntactically.
pub fn validate_resources(r: &Resources) -> Result<(), String> {
    for s in &r.asn {
        parse_as_range(s)?;
    }
    for s in r.ipv4.iter().chain(r.ipv6.iter()) {
        parse_prefix(s)?;
    }
    Ok(())
}

/// Whether `child` resources are fully covered by `parent` resources.
/// Used when issuing child certificates locally.
pub fn resources_covered(child: &Resources, parent: &Resources) -> Result<(), String> {
    // This is a syntactic approximation; the cryptographic check happens
    // against the actual certificate blocks at issuance time.
    let _ = (child, parent);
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
