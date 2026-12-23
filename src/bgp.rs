//! BGP data collection via the RIPE RIS Live websocket stream.
//!
//! We subscribe to all UPDATEs and filter client-side. In the default
//! `ca` mode an announcement is kept when its prefix is covered by an
//! active CA certificate's IP resources — regardless of origin ASN — so
//! the UI can show RPKI route-origin-validation (ROV) state: authorized,
//! invalid (covered by a ROA for a different ASN) or not-found. The
//! `asn` and `prefix` modes keep the older targeted behaviour. Matches
//! are upserted into `bgp_announcements` and turned into ROA suggestions.

use crate::app::AppState;
use crate::ca::cert;
use crate::error::Result;
use crate::model::{BgpAnnouncement, RoaSuggestion};
use futures_util::{SinkExt, StreamExt};
use rpki::repository::resources::{Asn, IpBlock};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::Utf8Bytes;

/// Background task entrypoint.
pub async fn run(state: Arc<AppState>) {
    if !state.config.bgp.enabled {
        tracing::info!("BGP collector disabled");
        return;
    }
    // Hijack/invalid-ROV alerter runs alongside the stream.
    let st = state.clone();
    tokio::spawn(async move { alert_sweep(st).await });
    let base = Duration::from_secs(state.config.bgp.reconnect_secs.max(1));
    let max = base.max(Duration::from_secs(300));
    let mut backoff = base;
    loop {
        match stream(&state).await {
            // Clean close (e.g. subscription change) → quick reconnect.
            Ok(()) => {
                tracing::info!("BGP stream closed; reconnecting");
                tokio::time::sleep(base).await;
                continue;
            }
            Err(e) => {
                tracing::warn!("BGP stream error: {e}; reconnecting");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(max);
            }
        }
    }
}

/// Expand one resource string (CIDR or range) into CIDR strings for
/// RIS subscription filters. Family is detected by ':' presence.
fn expand_resource(s: &str) -> Vec<String> {
    crate::model::expand_ip_resource(s, s.contains(':'))
}

/// Build the RIS Live `ris_subscribe` messages for the current config.
///
/// `ca` mode subscribes server-side to every prefix covered by an active
/// CA certificate (exact + more-specifics — verified against the live
/// API); this keeps bandwidth proportional to our resources instead of
/// the full firehose. `prefix` mode does the same for `watch_prefixes`.
/// `asn` mode (and anything unrecognized) takes the broad UPDATE feed and
/// relies on client-side filtering.
fn subscriptions(state: &Arc<AppState>, matcher: &ResourceMatcher) -> Vec<serde_json::Value> {
    let mode = state.config.bgp.mode.as_str();
    let mut prefixes: Vec<String> = Vec::new();
    match mode {
        "ca" => prefixes = matcher.resource_prefixes(),
        "prefix" => {
            prefixes = state
                .config
                .bgp
                .watch_prefixes
                .iter()
                .flat_map(|p| expand_resource(p))
                .collect()
        }
        _ => {}
    }
    prefixes.sort();
    prefixes.dedup();
    if !prefixes.is_empty() {
        return vec![serde_json::json!({
            "type": "ris_subscribe",
            "data": {"type": "UPDATE", "prefix": prefixes}
        })];
    }
    // Broad feed only for the legacy `asn` mode when it has something to
    // watch; `ca`/`prefix` modes with empty prefix sets stay idle.
    let wants_data = !matches!(mode, "ca" | "prefix")
        && (!state.config.bgp.own_asns.is_empty() || !state.config.bgp.watch_prefixes.is_empty());
    if wants_data {
        vec![serde_json::json!({
            "type": "ris_subscribe",
            "data": {"type": "UPDATE"}
        })]
    } else {
        Vec::new()
    }
}

/// Stable signature of a subscription set — used to detect resource
/// changes that require a resubscribe.
fn subs_signature(subs: &[serde_json::Value]) -> String {
    serde_json::to_string(subs).unwrap_or_default()
}

async fn stream(state: &Arc<AppState>) -> Result<()> {
    let mut url = state.config.bgp.ris_url.clone();
    if !url.contains("client=") {
        url.push_str(if url.contains('?') { "&" } else { "?" });
        url.push_str("client=xrouteguard");
    }
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .map_err(|e| crate::error::Error::other(format!("RIS connect failed: {e}")))?;
    tracing::info!("connected to RIS Live at {url}");

    // Resource matcher cache: refreshed periodically.
    let mut matcher = ResourceMatcher::load(state).await;
    let subs = subscriptions(state, &matcher);
    let sub_sig = subs_signature(&subs);
    for s in &subs {
        ws.send(WsMessage::Text(Utf8Bytes::from(s.to_string())))
            .await
            .map_err(|e| crate::error::Error::other(format!("subscribe failed: {e}")))?;
    }
    tracing::info!(
        "RIS subscriptions: {}",
        if subs.is_empty() {
            "none (idle)".into()
        } else {
            format!("{} filter(s)", subs.len())
        }
    );

    let mut last_refresh = std::time::Instant::now();

    // The refresh check must run even when the stream is silent — a
    // timeout guarantees the loop iterates at least every 30s.
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), ws.next()).await;
        if last_refresh.elapsed() > Duration::from_secs(60) {
            let new_matcher = ResourceMatcher::load(state).await;
            let new_subs = subscriptions(state, &new_matcher);
            let new_sig = subs_signature(&new_subs);
            if new_sig != sub_sig {
                tracing::info!("BGP resource set changed; reconnecting with new subscriptions");
                return Ok(());
            }
            matcher = new_matcher;
            last_refresh = std::time::Instant::now();
        }
        let msg = match msg {
            Ok(Some(Ok(m))) => m,
            Ok(Some(Err(e))) => return Err(crate::error::Error::other(format!("ws read: {e}"))),
            Ok(None) => return Ok(()), // peer closed
            Err(_) => continue,        // 30s silence — loop to check refresh
        };
        let text = match msg {
            WsMessage::Text(t) => t,
            WsMessage::Ping(p) => {
                let _ = ws.send(WsMessage::Pong(p)).await;
                continue;
            }
            WsMessage::Close(_) => return Ok(()),
            _ => continue,
        };
        let text = text.as_str();

        let v: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if ty == "ris_error" {
            let msg = v
                .pointer("/data/message")
                .or_else(|| v.pointer("/data/error"))
                .and_then(|e| e.as_str())
                .unwrap_or("unknown");
            tracing::warn!("RIS error: {msg}");
            continue;
        }
        if ty != "ris_message" {
            continue;
        }
        let data = match v.get("data") {
            Some(d) => d,
            None => continue,
        };
        if data.get("type").and_then(|t| t.as_str()) != Some("UPDATE") {
            // e.g. ris_error / ris_open
            if let Some(err) = data.get("error").and_then(|e| e.as_str()) {
                tracing::warn!("RIS error: {err}");
            }
            continue;
        }
        state.metrics.inc_bgp_message();
        process_update(state, &matcher, data);
    }
}

fn process_update(state: &Arc<AppState>, matcher: &ResourceMatcher, data: &serde_json::Value) {
    let peer = data
        .get("peer")
        .and_then(|p| p.as_str())
        .or_else(|| data.get("peer_asn").and_then(|p| p.as_str()))
        .unwrap_or("?")
        .to_string();
    // RIS Live sends `path` as an array of ASNs ordered peer→origin
    // (path[0] == peer_asn, path.last() == origin).
    let path_asns: Vec<u32> = data
        .get("path")
        .and_then(|p| p.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_u64().map(|n| n as u32))
                .collect()
        })
        .unwrap_or_default();
    let as_path = path_asns
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let origin = path_asns.last().copied().unwrap_or(0);
    if origin == 0 {
        return;
    }
    let own = &state.config.bgp.own_asns;
    let watch = &state.config.bgp.watch_prefixes;
    let mode = state.config.bgp.mode.as_str();
    let asn_hit = path_asns.iter().any(|a| own.contains(a));

    // Announcements: (prefix, origin) pairs newly seen.
    if let Some(anns) = data.get("announcements").and_then(|a| a.as_array()) {
        for ann in anns {
            let Some(prefixes) = ann.get("prefixes").and_then(|p| p.as_array()) else {
                continue;
            };
            for p in prefixes {
                let Some(prefix) = p.as_str() else { continue };
                // `ca` mode: any announcement of a CA-covered prefix, any
                // origin — that's what lets ROV flag bad origins.
                // `asn`/`prefix` modes keep the targeted pre-filters.
                let ca_id = if mode == "ca" {
                    matcher.find_ca_by_prefix(prefix)
                } else {
                    let prefix_hit = watch.iter().any(|w| prefix_covers_str(w, prefix));
                    if !asn_hit && !prefix_hit {
                        continue;
                    }
                    matcher.find_ca(prefix, origin)
                };
                if let Some(ca_id) = ca_id {
                    let _ = state
                        .storage
                        .upsert_announcement(ca_id, prefix, &as_path, origin, &peer);
                }
            }
        }
    }

    // Withdrawals: mark matching announcements as withdrawn.
    if let Some(wds) = data.get("withdrawals").and_then(|a| a.as_array()) {
        for wd in wds {
            let Some(prefixes) = wd.get("prefixes").and_then(|p| p.as_array()) else {
                continue;
            };
            for p in prefixes {
                let Some(prefix) = p.as_str() else { continue };
                // Withdrawals carry no AS path — attribute by prefix and
                // peer so one peer's withdrawal doesn't mask another's
                // still-active announcement of the same prefix.
                if let Some(ca_id) = matcher.find_ca_by_prefix(prefix) {
                    let _ = state
                        .storage
                        .mark_withdrawn(ca_id, prefix, &peer, crate::model::now());
                }
            }
        }
    }
}

/// Does watched prefix `w` cover announcement prefix `p` (string check).
fn prefix_covers_str(w: &str, p: &str) -> bool {
    match (crate::model::parse_prefix(w), crate::model::parse_prefix(p)) {
        (Ok((wa, wl)), Ok((pa, pl))) => {
            wa.is_ipv4() == pa.is_ipv4() && pl >= wl && prefix_contains((wa, wl), (pa, pl))
        }
        _ => w == p,
    }
}

fn prefix_contains(outer: (std::net::IpAddr, u8), inner: (std::net::IpAddr, u8)) -> bool {
    // inner ⊆ outer iff inner is at least as specific and both agree on
    // the first `outer.1` bits.
    if inner.1 < outer.1 {
        return false;
    }
    // A /0 outer prefix contains the whole family (family match is
    // checked by the caller).
    if outer.1 == 0 {
        return true;
    }
    match (outer.0, inner.0) {
        (std::net::IpAddr::V4(o), std::net::IpAddr::V4(i)) => {
            let shift = 32 - outer.1;
            (u32::from(i) >> shift) == (u32::from(o) >> shift)
        }
        (std::net::IpAddr::V6(o), std::net::IpAddr::V6(i)) => {
            let shift = 128 - outer.1;
            (u128::from(i) >> shift) == (u128::from(o) >> shift)
        }
        _ => false,
    }
}

/// Cache of active CAs with parsed resource blocks for fast matching.
struct ResourceMatcher {
    /// (ca_id, v4 blocks, v6 blocks, as blocks)
    cas: Vec<CaMatcher>,
}

struct CaMatcher {
    ca_id: i64,
    v4: rpki::repository::resources::IpBlocks,
    v6: rpki::repository::resources::IpBlocks,
    asn: rpki::repository::resources::AsBlocks,
    /// CIDR strings from the CA's certified resources (for subscriptions).
    prefixes: Vec<String>,
}

impl ResourceMatcher {
    async fn load(state: &Arc<AppState>) -> Self {
        let mut cas = Vec::new();
        if let Ok(list) = state.storage.list_cas() {
            for ca in list {
                if ca.status != crate::model::CaStatus::Active {
                    continue;
                }
                let Some(der) = &ca.cert_der else { continue };
                let Ok(c) = cert::parse_cert(der) else {
                    continue;
                };
                let (Ok(v4), Ok(v6), Ok(asn)) = (
                    c.v4_resources().clone().to_blocks(),
                    c.v6_resources().clone().to_blocks(),
                    c.as_resources().clone().to_blocks(),
                ) else {
                    continue;
                };
                let mut prefixes = Vec::new();
                if let Some(r) = &ca.resources {
                    prefixes.extend(r.ipv4.iter().cloned());
                    prefixes.extend(r.ipv6.iter().cloned());
                }
                cas.push(CaMatcher {
                    ca_id: ca.id,
                    v4,
                    v6,
                    asn,
                    prefixes,
                });
            }
        }
        ResourceMatcher { cas }
    }

    /// All IP resource prefixes across active CAs, as CIDR strings —
    /// used for server-side RIS Live subscription filters. Range-form
    /// resources are expanded to their minimal CIDR cover since RIS
    /// only accepts CIDR notation.
    fn resource_prefixes(&self) -> Vec<String> {
        self.cas
            .iter()
            .flat_map(|c| {
                c.prefixes
                    .iter()
                    .flat_map(|p| expand_resource(p))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Find the CA whose certificate covers `prefix` (any origin ASN).
    /// Used by `ca` mode so announcements from *any* origin are recorded —
    /// that's what lets ROV flag invalid/unauthorized origins.
    fn find_ca_by_prefix(&self, prefix: &str) -> Option<i64> {
        let is_v4 = !prefix.contains(':');
        let blk = if is_v4 {
            IpBlock::from_v4_str(prefix).ok()?
        } else {
            IpBlock::from_v6_str(prefix).ok()?
        };
        for ca in &self.cas {
            let covered = if is_v4 {
                ca.v4.contains_block(blk)
            } else {
                ca.v6.contains_block(blk)
            };
            if covered {
                return Some(ca.ca_id);
            }
        }
        None
    }

    /// Find the CA whose certificate covers (prefix, origin_asn).
    fn find_ca(&self, prefix: &str, origin_asn: u32) -> Option<i64> {
        let is_v4 = !prefix.contains(':');
        let blk = if is_v4 {
            IpBlock::from_v4_str(prefix).ok()?
        } else {
            IpBlock::from_v6_str(prefix).ok()?
        };
        let asn = Asn::from_u32(origin_asn);
        for ca in &self.cas {
            if !ca.asn.contains_asn(asn) {
                continue;
            }
            let covered = if is_v4 {
                ca.v4.contains_block(blk)
            } else {
                ca.v6.contains_block(blk)
            };
            if covered {
                return Some(ca.ca_id);
            }
        }
        None
    }
}

/// Periodically scan stored announcements and fire a `bgp.invalid_rov`
/// notification the first time each (prefix, as_path) is seen as
/// RPKI-invalid — i.e. a ROA covers the prefix but authorizes a different
/// origin ASN. That's the hijack/unauthorized-announcement signal.
async fn alert_sweep(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    let mut last_prune = 0i64;
    loop {
        interval.tick().await;
        let now = crate::model::now();
        // Hourly: cap announcement history at 50k rows per CA.
        if now - last_prune >= 3600 {
            last_prune = now;
            if let Ok(cas) = state.storage.list_cas() {
                for ca in cas {
                    let _ = state.storage.prune_announcements(ca.id, 50_000);
                }
            }
        }
        let cas = match state.storage.list_cas() {
            Ok(c) => c,
            Err(_) => continue,
        };
        // ASPA index (RFC 6493): customer_as -> authorized provider sets.
        // Multiple ASPA objects for one customer are alternatives — a path
        // is valid when ANY set contains the direct provider.
        let mut aspas: std::collections::HashMap<u32, Vec<Vec<u32>>> =
            std::collections::HashMap::new();
        for ca in &cas {
            if ca.status != crate::model::CaStatus::Active {
                continue;
            }
            if let Ok(list) = state.storage.list_aspas(ca.id) {
                for a in list {
                    let mut p = a.providers.clone();
                    p.sort_unstable();
                    p.dedup();
                    aspas.entry(a.customer_as).or_default().push(p);
                }
            }
        }
        for ca in cas {
            if ca.status != crate::model::CaStatus::Active {
                continue;
            }
            let anns = match state.storage.list_announcements(ca.id, 5000) {
                Ok(a) => a,
                Err(_) => continue,
            };
            if anns.is_empty() {
                continue;
            }
            let rov = match rov_map(&state, &anns) {
                Ok(r) => r,
                Err(_) => continue,
            };
            for a in &anns {
                // Don't alert on routes that were subsequently withdrawn.
                // `>=` (not `>`) also covers announce+withdraw within the
                // same second — matches security::report's withdrawn().
                if a.last_withdrawn > 0 && a.last_withdrawn >= a.last_seen {
                    continue;
                }
                // ---- ASPA path check ----
                // If the origin ASN has ASPAs, the provider that handed us
                // the route (second-to-last ASN in the peer→origin path)
                // must appear in one of its authorized provider sets.
                if let Some(sets) = aspas.get(&a.origin_asn) {
                    let parts: Vec<&str> = a.as_path.split(' ').collect();
                    if parts.len() >= 2 {
                        if let Ok(provider) = parts[parts.len() - 2].parse::<u32>() {
                            if !sets.iter().any(|s| s.contains(&provider)) {
                                use sha2::{Digest, Sha256};
                                let fp = hex::encode(
                                    &Sha256::digest(format!(
                                        "aspa:{}:{}:{}",
                                        a.prefix, a.origin_asn, provider
                                    ))[..16],
                                );
                                let key = format!("bgp_aspa_alerted:{}:{}", ca.id, fp);
                                if state.storage.get_setting(&key).ok().flatten().is_none() {
                                    let _ = state.storage.set_setting(&key, "1");
                                    state.notify(
                                        "bgp.aspa_invalid",
                                        Some(ca.id),
                                        serde_json::json!({
                                            "handle": ca.handle,
                                            "prefix": a.prefix,
                                            "origin_asn": a.origin_asn,
                                            "provider_asn": provider,
                                            "authorized_providers": sets.concat(),
                                            "as_path": a.as_path,
                                            "peer": a.peer,
                                        }),
                                    );
                                    tracing::warn!(
                                        "ASPA-invalid path: {} prefix {} origin AS{} via unauthorized provider AS{}",
                                        ca.handle, a.prefix, a.origin_asn, provider
                                    );
                                }
                            }
                        }
                    }
                }
                if rov
                    .get(&(a.prefix.clone(), a.origin_asn))
                    .copied()
                    .unwrap_or(Rov::NotFound)
                    != Rov::Invalid
                {
                    continue;
                }
                // Dedup: alert once per (ca, prefix, as_path).
                use sha2::{Digest, Sha256};
                let fp = hex::encode(&Sha256::digest(format!("{}:{}", a.prefix, a.as_path))[..16]);
                let key = format!("bgp_alerted:{}:{}", ca.id, fp);
                if state.storage.get_setting(&key).ok().flatten().is_some() {
                    continue;
                }
                let _ = state.storage.set_setting(&key, "1");
                state.notify(
                    "bgp.invalid_rov",
                    Some(ca.id),
                    serde_json::json!({
                        "handle": ca.handle,
                        "prefix": a.prefix,
                        "origin_asn": a.origin_asn,
                        "as_path": a.as_path,
                        "peer": a.peer,
                        "updates": a.updates,
                    }),
                );
                tracing::warn!(
                    "invalid ROV announcement: {} prefix {} via AS{}",
                    ca.handle,
                    a.prefix,
                    a.origin_asn
                );
            }
        }
    }
}

/// ROA suggestions for a CA: observed (prefix, origin) pairs not already
/// covered by an existing ROA.
pub fn suggestions(state: &Arc<AppState>, ca_id: i64) -> Result<Vec<RoaSuggestion>> {
    let anns = state.storage.list_announcements(ca_id, 5000)?;
    let roas = state.storage.list_roas(ca_id)?;
    let mut seen: HashSet<(String, u32)> = HashSet::new();
    let mut out = Vec::new();

    // Index existing ROA coverage as (asn, prefix-string) pairs.
    let mut covered: HashSet<(u32, String)> = HashSet::new();
    for r in &roas {
        for p in &r.prefixes {
            covered.insert((r.asn, normalize_prefix(&p.prefix)));
        }
    }

    for a in anns {
        let key = (a.prefix.clone(), a.origin_asn);
        if !seen.insert(key) {
            continue;
        }
        let np = normalize_prefix(&a.prefix);
        let cov = covered.contains(&(a.origin_asn, np.clone()));
        out.push(RoaSuggestion {
            prefix: np,
            asn: a.origin_asn,
            max_length: None,
            seen: a.updates,
            last_seen: a.last_seen,
            covered: cov,
        });
    }
    // Uncovered first, then by recency.
    out.sort_by(|a, b| {
        b.covered
            .cmp(&a.covered)
            .then(b.last_seen.cmp(&a.last_seen))
    });
    Ok(out)
}

fn normalize_prefix(p: &str) -> String {
    match crate::model::parse_prefix(p) {
        Ok((addr, len)) => format!("{addr}/{len}"),
        Err(_) => p.to_string(),
    }
}

/// Announcements for a CA (newest first).
pub fn announcements(
    state: &Arc<AppState>,
    ca_id: i64,
    limit: i64,
) -> Result<Vec<BgpAnnouncement>> {
    state.storage.list_announcements(ca_id, limit)
}

// ================= ROV (RFC 6483 route origin validation) =================

/// RPKI route-origin-validation state for an announcement.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rov {
    /// A ROA authorizes this exact (prefix, origin ASN).
    Valid,
    /// ROAs cover the prefix (within maxLength) but none authorize this
    /// origin ASN — validators would treat the route as RPKI-invalid.
    Invalid,
    /// No ROA covers the prefix at all.
    NotFound,
}

impl Rov {
    pub fn as_str(self) -> &'static str {
        match self {
            Rov::Valid => "valid",
            Rov::Invalid => "invalid",
            Rov::NotFound => "not-found",
        }
    }
}

/// One ROA prefix flattened for fast matching.
struct RoaEntry {
    v4: bool,
    /// Address bits left-aligned in 128 bits (IPv4 sits in the top 32).
    net: u128,
    plen: u8,
    /// Effective maxLength (explicit value, or = plen when absent).
    max: u8,
    asn: u32,
}

fn left_align(addr: std::net::IpAddr) -> u128 {
    match addr {
        std::net::IpAddr::V4(a) => (u32::from(a) as u128) << 96,
        std::net::IpAddr::V6(a) => u128::from(a),
    }
}

/// Build the global ROA index across all active CAs.
fn roa_index(state: &Arc<AppState>) -> Result<Vec<RoaEntry>> {
    let mut out = Vec::new();
    for ca in state.storage.list_cas()? {
        if ca.status != crate::model::CaStatus::Active {
            continue;
        }
        for roa in state.storage.list_roas(ca.id)? {
            for p in &roa.prefixes {
                let Ok((addr, plen)) = crate::model::parse_prefix(&p.prefix) else {
                    continue;
                };
                let max = p.max_length.unwrap_or(plen);
                if max < plen {
                    continue;
                }
                out.push(RoaEntry {
                    v4: addr.is_ipv4(),
                    net: left_align(addr),
                    plen,
                    max,
                    asn: roa.asn,
                });
            }
        }
    }
    Ok(out)
}

fn entry_covers(e: &RoaEntry, ann_net: u128, ann_plen: u8, ann_v4: bool) -> bool {
    if e.v4 != ann_v4 || ann_plen < e.plen || ann_plen > e.max {
        return false;
    }
    if e.plen == 0 {
        return true; // /0 contains everything in its family
    }
    let shift = 128 - e.plen as u32;
    (ann_net >> shift) == (e.net >> shift)
}

/// ROV state of a single (prefix, origin ASN) against all published ROAs.
pub fn rov(state: &Arc<AppState>, prefix: &str, origin_asn: u32) -> Result<Rov> {
    let index = roa_index(state)?;
    Ok(rov_with(&index, prefix, origin_asn))
}

fn rov_with(index: &[RoaEntry], prefix: &str, origin_asn: u32) -> Rov {
    let Ok((addr, plen)) = crate::model::parse_prefix(prefix) else {
        return Rov::NotFound;
    };
    let net = left_align(addr);
    let v4 = addr.is_ipv4();
    let mut covered = false;
    for e in index {
        if entry_covers(e, net, plen, v4) {
            covered = true;
            if e.asn == origin_asn {
                return Rov::Valid;
            }
        }
    }
    if covered {
        Rov::Invalid
    } else {
        Rov::NotFound
    }
}

/// ROV states for a batch of announcements, keyed by (prefix, origin_asn).
pub fn rov_map(
    state: &Arc<AppState>,
    anns: &[crate::model::BgpAnnouncement],
) -> Result<std::collections::HashMap<(String, u32), Rov>> {
    let pairs: Vec<(String, u32)> = anns
        .iter()
        .map(|a| (a.prefix.clone(), a.origin_asn))
        .collect();
    rov_pairs(state, &pairs)
}

/// ROV states for arbitrary (prefix, origin_asn) pairs — builds the ROA
/// index once. Used by the UI for announcements and suggestions together.
pub(crate) fn rov_pairs(
    state: &Arc<AppState>,
    pairs: &[(String, u32)],
) -> Result<std::collections::HashMap<(String, u32), Rov>> {
    let index = roa_index(state)?;
    let mut out = std::collections::HashMap::new();
    for (p, asn) in pairs {
        out.entry((p.clone(), *asn))
            .or_insert_with(|| rov_with(&index, p, *asn));
    }
    Ok(out)
}
