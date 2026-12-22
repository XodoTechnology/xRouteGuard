//! BGP data collection via the RIPE RIS Live websocket stream.
//!
//! We subscribe to all UPDATEs and filter client-side: an announcement is
//! kept when its AS path contains one of our configured ASNs (or the prefix
//! is in the watch list), and the (prefix, origin ASN) pair is covered by
//! one of our active CA certificates. Matches are upserted into
//! `bgp_announcements` and later turned into ROA suggestions.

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
    let mut backoff = Duration::from_secs(1);
    loop {
        match stream(&state).await {
            Ok(()) => tracing::info!("BGP stream closed; reconnecting"),
            Err(e) => tracing::warn!("BGP stream error: {e}; reconnecting"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(300));
    }
}

async fn stream(state: &Arc<AppState>) -> Result<()> {
    let url = state.config.bgp.ris_url.clone();
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .map_err(|e| crate::error::Error::other(format!("RIS connect failed: {e}")))?;
    tracing::info!("connected to RIS Live at {url}");

    // Subscribe to all peers/hosts.
    let sub = serde_json::json!({
        "type": "ris_message",
        "data": {"type": "UPDATE", "peer": "all", "host": "all"}
    });
    ws.send(WsMessage::Text(Utf8Bytes::from(sub.to_string())))
        .await
        .map_err(|e| crate::error::Error::other(format!("subscribe failed: {e}")))?;

    // Resource matcher cache: refreshed periodically.
    let mut matcher = ResourceMatcher::load(state).await;
    let mut last_refresh = std::time::Instant::now();

    while let Some(msg) = ws.next().await {
        let msg = match msg {
            Ok(m) => m,
            Err(e) => return Err(crate::error::Error::other(format!("ws read: {e}"))),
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

        if last_refresh.elapsed() > Duration::from_secs(60) {
            matcher = ResourceMatcher::load(state).await;
            last_refresh = std::time::Instant::now();
        }

        let v: serde_json::Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if v.get("type").and_then(|t| t.as_str()) != Some("ris_message") {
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
    Ok(())
}

fn process_update(state: &Arc<AppState>, matcher: &ResourceMatcher, data: &serde_json::Value) {
    let peer = data
        .get("peer")
        .and_then(|p| p.as_str())
        .unwrap_or("?")
        .to_string();
    let anns = match data.get("announcements").and_then(|a| a.as_array()) {
        Some(a) => a,
        None => return,
    };
    let own = &state.config.bgp.own_asns;
    let watch = &state.config.bgp.watch_prefixes;

    for ann in anns {
        let aspath = ann.get("aspath").and_then(|a| a.as_str()).unwrap_or("");
        let prefixes = match ann.get("prefixes").and_then(|p| p.as_array()) {
            Some(p) => p,
            None => continue,
        };
        // Cheap pre-filter on AS path before touching prefixes.
        let path_asns: Vec<u32> = aspath
            .split_whitespace()
            .filter_map(|t| t.parse::<u32>().ok())
            .collect();
        let asn_hit = path_asns.iter().any(|a| own.contains(a));
        let origin = path_asns.last().copied().unwrap_or(0);
        if origin == 0 {
            continue;
        }

        for p in prefixes {
            let prefix = match p.as_str() {
                Some(s) => s,
                None => continue,
            };
            let prefix_hit = watch.iter().any(|w| prefix_covers_str(w, prefix));
            if !asn_hit && !prefix_hit {
                continue;
            }
            if let Some(ca_id) = matcher.find_ca(prefix, origin) {
                let _ = state
                    .storage
                    .upsert_announcement(ca_id, prefix, aspath, origin, &peer);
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
                cas.push(CaMatcher {
                    ca_id: ca.id,
                    v4,
                    v6,
                    asn,
                });
            }
        }
        ResourceMatcher { cas }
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
