//! ROV (RFC 6483 route origin validation) tests: valid / invalid /
//! not-found classification, maxLength handling, and family separation.

use std::sync::Arc;
use xrouteguard::app::AppState;
use xrouteguard::bgp::{self, Rov};
use xrouteguard::config::Config;
use xrouteguard::model::*;
use xrouteguard::storage::Storage;

fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        data_dir: dir.path().to_path_buf(),
        repo_https_base: "https://rpki.test/rpki".into(),
        repo_rsync_base: "rsync://rpki.test/rpki".into(),
        ..Default::default()
    };
    cfg.ensure_dirs().unwrap();
    let storage = Arc::new(Storage::open(&cfg.db_path()).unwrap());
    let state = Arc::new(AppState::new(Arc::new(cfg), storage));
    (dir, state)
}

fn res(asn: &str, v4: &str, v6: &str) -> Resources {
    Resources {
        asn: if asn.is_empty() {
            vec![]
        } else {
            vec![asn.into()]
        },
        ipv4: if v4.is_empty() {
            vec![]
        } else {
            vec![v4.into()]
        },
        ipv6: if v6.is_empty() {
            vec![]
        } else {
            vec![v6.into()]
        },
    }
}

/// Active TA covering AS64500 and 10.0.0.0/8, with one ROA:
/// AS64500 may originate 10.1.0.0/16 (maxLength 24).
fn state_with_roa() -> (tempfile::TempDir, Arc<AppState>, i64) {
    let (dir, state) = test_state();
    let ca = xrouteguard::ca::create_ca(
        &state,
        &xrouteguard::ca::NewCa {
            handle: "ta".into(),
            name: "ta".into(),
            repo_rsync_base: None,
            repo_https_base: None,
            parent_kind: Some(ParentKind::SelfSigned),
            parent_ca_id: None,
        },
    )
    .unwrap();
    xrouteguard::ca::bootstrap_self_signed(&state, ca.id, &res("64500", "10.0.0.0/8", "")).unwrap();
    xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.1.0.0/16".into(),
            max_length: Some(24),
        }],
        "test",
        "test",
    )
    .unwrap();
    (dir, state, ca.id)
}

#[test]
fn rov_valid_exact_and_more_specific() {
    let (_dir, state, _ca) = state_with_roa();
    // Origin matches ROA ASN, prefix inside ROA range, len <= maxLength.
    assert_eq!(bgp::rov(&state, "10.1.0.0/16", 64500).unwrap(), Rov::Valid);
    assert_eq!(bgp::rov(&state, "10.1.2.0/24", 64500).unwrap(), Rov::Valid,);
}

#[test]
fn rov_invalid_wrong_origin() {
    let (_dir, state, _ca) = state_with_roa();
    // Prefix covered by ROA but origin ASN differs → invalid (hijack signal).
    assert_eq!(
        bgp::rov(&state, "10.1.2.0/24", 64496).unwrap(),
        Rov::Invalid
    );
    assert_eq!(bgp::rov(&state, "10.1.0.0/16", 1).unwrap(), Rov::Invalid);
}

#[test]
fn rov_not_found_cases() {
    let (_dir, state, _ca) = state_with_roa();
    // Prefix outside the ROA's prefix entirely.
    assert_eq!(
        bgp::rov(&state, "10.9.0.0/16", 64500).unwrap(),
        Rov::NotFound
    );
    // More specific than maxLength → ROA does not cover it.
    assert_eq!(
        bgp::rov(&state, "10.1.2.0/25", 64500).unwrap(),
        Rov::NotFound
    );
    // Wrong family.
    assert_eq!(
        bgp::rov(&state, "2001:db8::/32", 64500).unwrap(),
        Rov::NotFound
    );
    // Garbage prefix.
    assert_eq!(
        bgp::rov(&state, "not-a-prefix", 64500).unwrap(),
        Rov::NotFound
    );
}

#[test]
fn rov_map_and_announcement_flow() {
    let (_dir, state, ca_id) = state_with_roa();
    state
        .storage
        .upsert_announcement(ca_id, "10.1.2.0/24", "64500 64501", 64500, "10.0.0.1")
        .unwrap();
    state
        .storage
        .upsert_announcement(ca_id, "10.1.3.0/24", "64496 64502", 64496, "10.0.0.2")
        .unwrap();
    let anns = state.storage.list_announcements(ca_id, 100).unwrap();
    assert_eq!(anns.len(), 2);
    let m = bgp::rov_map(&state, &anns).unwrap();
    assert_eq!(
        m.get(&("10.1.2.0/24".to_string(), 64500)),
        Some(&Rov::Valid)
    );
    assert_eq!(
        m.get(&("10.1.3.0/24".to_string(), 64496)),
        Some(&Rov::Invalid)
    );
}

#[test]
fn rov_ignores_inactive_ca_roas() {
    let (dir, state, ca_id) = state_with_roa();
    // Suspend the CA → its ROAs no longer count for ROV.
    xrouteguard::ca::set_status(&state, ca_id, CaStatus::Suspended, "test").unwrap();
    assert_eq!(
        bgp::rov(&state, "10.1.2.0/24", 64500).unwrap(),
        Rov::NotFound
    );
    drop(dir);
}
