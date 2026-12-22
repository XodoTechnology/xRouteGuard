//! BGP security reporting: aggregates RPKI route-origin-validation state
//! across all collected announcements into an operator-facing summary —
//! invalid origins (hijack candidates), coverage gaps (announced prefixes
//! with no ROA), certificate expiry, and collector liveness.

use crate::app::AppState;
use crate::bgp::Rov;
use crate::error::Result;
use crate::model::{now, BgpAnnouncement, CaStatus};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

/// How many recent announcements per CA feed the ROV breakdown. Keeps the
/// report bounded on busy CAs while staying representative.
const SAMPLE_PER_CA: i64 = 5_000;
/// Certificates inside this window are flagged as expiring.
const EXPIRY_WARN_DAYS: i64 = 90;
/// Max rows returned in each top-N table.
const TOP_N: usize = 50;

#[derive(Clone, Debug, Serialize)]
pub struct SecurityReport {
    pub generated_at: i64,
    pub bgp_enabled: bool,
    /// Newest announcement timestamp across all CAs (0 = none yet).
    pub last_update: i64,
    pub totals: Totals,
    /// ROV breakdown over the sampled announcements.
    pub rov: RovCounts,
    /// Most-seen (prefix, origin) pairs that are RPKI-invalid.
    pub invalid: Vec<InvalidPair>,
    /// Most-seen (prefix, origin) pairs with no covering ROA.
    pub uncovered: Vec<UncoveredPair>,
    /// Active CAs whose certificate expires within EXPIRY_WARN_DAYS.
    pub expiring: Vec<ExpiringCa>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Totals {
    pub announcements: i64,
    pub withdrawn: i64,
    pub active_cas: usize,
    pub roas: usize,
    pub aspas: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RovCounts {
    pub valid: usize,
    pub invalid: usize,
    pub not_found: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct InvalidPair {
    pub ca_handle: String,
    pub prefix: String,
    pub origin_asn: u32,
    /// Distinct AS paths observed for this pair.
    pub paths: usize,
    pub updates: i64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct UncoveredPair {
    pub ca_handle: String,
    pub prefix: String,
    pub origin_asn: u32,
    pub updates: i64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExpiringCa {
    pub handle: String,
    pub days_left: i64,
    pub not_after: String,
}

fn withdrawn(a: &BgpAnnouncement) -> bool {
    a.last_withdrawn > 0 && a.last_withdrawn >= a.last_seen
}

/// Build the full security report. The ROA index and announcement sample
/// are each built once.
pub fn report(state: &Arc<AppState>) -> Result<SecurityReport> {
    let cas = state.storage.list_cas()?;
    let mut totals = Totals {
        active_cas: cas.iter().filter(|c| c.status == CaStatus::Active).count(),
        ..Default::default()
    };

    // Gather the announcement sample and per-CA totals.
    let mut sample: Vec<(String, BgpAnnouncement)> = Vec::new();
    let mut last_update = 0i64;
    for ca in &cas {
        if ca.status != CaStatus::Active {
            continue;
        }
        totals.announcements += state.storage.count_announcements(ca.id)?;
        totals.roas += state.storage.list_roas(ca.id)?.len();
        totals.aspas += state.storage.list_aspas(ca.id)?.len();
        for a in state.storage.list_announcements(ca.id, SAMPLE_PER_CA)? {
            if withdrawn(&a) {
                totals.withdrawn += 1;
            }
            last_update = last_update.max(a.last_seen);
            sample.push((ca.handle.clone(), a));
        }
    }

    // Batch ROV over the whole sample in one index build.
    let pairs: Vec<(String, u32)> = sample
        .iter()
        .map(|(_, a)| (a.prefix.clone(), a.origin_asn))
        .collect();
    let rov_map = crate::bgp::rov_pairs(state, &pairs)?;

    let mut rov = RovCounts::default();
    let mut invalid: BTreeMap<(String, String, u32), (InvalidPair, HashSet<String>)> =
        BTreeMap::new();
    let mut uncovered: BTreeMap<(String, String, u32), UncoveredPair> = BTreeMap::new();

    for (handle, a) in &sample {
        let r = rov_map
            .get(&(a.prefix.clone(), a.origin_asn))
            .copied()
            .unwrap_or(Rov::NotFound);
        match r {
            Rov::Valid => rov.valid += 1,
            Rov::Invalid => rov.invalid += 1,
            Rov::NotFound => rov.not_found += 1,
        }
        if withdrawn(a) {
            continue; // currently withdrawn — not an active concern
        }
        match r {
            Rov::Invalid => {
                let e = invalid
                    .entry((handle.clone(), a.prefix.clone(), a.origin_asn))
                    .or_insert_with(|| {
                        (
                            InvalidPair {
                                ca_handle: handle.clone(),
                                prefix: a.prefix.clone(),
                                origin_asn: a.origin_asn,
                                paths: 0,
                                updates: 0,
                                last_seen: 0,
                            },
                            HashSet::new(),
                        )
                    });
                e.0.updates += a.updates;
                e.0.last_seen = e.0.last_seen.max(a.last_seen);
                e.1.insert(a.as_path.clone());
            }
            Rov::NotFound => {
                let e = uncovered
                    .entry((handle.clone(), a.prefix.clone(), a.origin_asn))
                    .or_insert_with(|| UncoveredPair {
                        ca_handle: handle.clone(),
                        prefix: a.prefix.clone(),
                        origin_asn: a.origin_asn,
                        updates: 0,
                        last_seen: 0,
                    });
                e.updates += a.updates;
                e.last_seen = e.last_seen.max(a.last_seen);
            }
            Rov::Valid => {}
        }
    }

    let mut invalid_v: Vec<InvalidPair> = invalid
        .into_values()
        .map(|(mut p, paths)| {
            p.paths = paths.len();
            p
        })
        .collect();
    invalid_v.sort_by(|a, b| {
        b.updates
            .cmp(&a.updates)
            .then(b.last_seen.cmp(&a.last_seen))
    });
    invalid_v.truncate(TOP_N);
    let mut uncovered_v: Vec<UncoveredPair> = uncovered.into_values().collect();
    uncovered_v.sort_by(|a, b| {
        b.updates
            .cmp(&a.updates)
            .then(b.last_seen.cmp(&a.last_seen))
    });
    uncovered_v.truncate(TOP_N);

    // Certificate expiry.
    let mut expiring = Vec::new();
    for ca in &cas {
        if ca.status != CaStatus::Active {
            continue;
        }
        let Some(der) = &ca.cert_der else { continue };
        let Ok(cert) = crate::ca::cert::parse_cert(der) else {
            continue;
        };
        let not_after: chrono::DateTime<chrono::Utc> = cert.validity().not_after().into();
        let days_left = (not_after.timestamp() - now()) / 86_400;
        if days_left <= EXPIRY_WARN_DAYS {
            expiring.push(ExpiringCa {
                handle: ca.handle.clone(),
                days_left,
                not_after: not_after.to_rfc3339(),
            });
        }
    }
    expiring.sort_by_key(|e| e.days_left);

    Ok(SecurityReport {
        generated_at: now(),
        bgp_enabled: state.config.bgp.enabled,
        last_update,
        totals,
        rov,
        invalid: invalid_v,
        uncovered: uncovered_v,
        expiring,
    })
}
