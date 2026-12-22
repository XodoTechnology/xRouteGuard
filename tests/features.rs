//! Feature tests: GitOps config export/apply, delegation-portal tokens,
//! and multi-target publish configuration.

use std::sync::Arc;
use xrouteguard::app::AppState;
use xrouteguard::config::{Config, PublishTarget};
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

fn res(asn: &str, v4: &str) -> Resources {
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
        ipv6: vec![],
    }
}

fn ta(state: &Arc<AppState>, handle: &str, r: &Resources) -> Ca {
    let ca = xrouteguard::ca::create_ca(
        state,
        &xrouteguard::ca::NewCa {
            handle: handle.into(),
            name: handle.into(),
            repo_rsync_base: None,
            repo_https_base: None,
            parent_kind: Some(ParentKind::SelfSigned),
            parent_ca_id: None,
        },
    )
    .unwrap();
    xrouteguard::ca::bootstrap_self_signed(state, ca.id, r).unwrap()
}

// ================= gitops =================

#[test]
fn gitops_export_and_apply_roundtrip() {
    let (_dir, state) = test_state();
    let root = ta(&state, "ROOT", &res("64500-64510", "10.0.0.0/8"));
    xrouteguard::ca::add_roa(
        &state,
        root.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.1.0.0/16".into(),
            max_length: Some(24),
        }],
        "test-roa",
        "admin",
    )
    .unwrap();

    let doc = xrouteguard::gitops::export(&state).unwrap();
    assert_eq!(doc.kind, xrouteguard::gitops::KIND);
    let root_doc = doc.cas.iter().find(|c| c.handle == "ROOT").unwrap();
    assert_eq!(root_doc.roas.len(), 1);
    assert_eq!(root_doc.roas[0].asn, 64500);

    // Applying the same doc is a no-op.
    let rep = xrouteguard::gitops::apply(&state, &doc, "admin").unwrap();
    assert_eq!(rep.added_roas, 0);
    assert_eq!(rep.added_aspas, 0);
    assert_eq!(rep.removed_roas, 0);
    assert!(rep.errors.is_empty());
}

#[test]
fn gitops_apply_creates_self_signed_ca_and_roas() {
    let (_dir, state) = test_state();
    // Pre-seed a root so the new CA's resources don't matter for coverage
    // (self-signed CAs validate ROAs against their own cert resources).
    let doc = xrouteguard::gitops::ConfigDoc {
        kind: xrouteguard::gitops::KIND.into(),
        version: 1,
        prune: false,
        cas: vec![xrouteguard::gitops::CaDoc {
            handle: "GITOPS-NEW".into(),
            name: Some("GitOps CA".into()),
            status: None,
            parent_kind: Some("self_signed".into()),
            parent_handle: None,
            resources: Some(res("64600-64610", "192.0.2.0/24")),
            roas: vec![xrouteguard::gitops::RoaDoc {
                asn: 64600,
                prefixes: vec![RoaPrefix {
                    prefix: "192.0.2.0/24".into(),
                    max_length: None,
                }],
                comment: "declared".into(),
            }],
            aspas: vec![xrouteguard::gitops::AspaDoc {
                customer_as: 64601,
                providers: vec![64600],
                comment: String::new(),
            }],
        }],
    };
    let rep = xrouteguard::gitops::apply(&state, &doc, "gitops").unwrap();
    assert_eq!(rep.created_cas, vec!["GITOPS-NEW".to_string()]);
    assert_eq!(rep.added_roas, 1);
    assert_eq!(rep.added_aspas, 1);
    assert!(rep.errors.is_empty());

    // CA exists, is bootstrapped and active.
    let ca = state
        .storage
        .get_ca_by_handle("GITOPS-NEW")
        .unwrap()
        .unwrap();
    assert!(ca.cert_der.is_some());
    assert_eq!(ca.status, CaStatus::Active);
    assert_eq!(state.storage.list_roas(ca.id).unwrap().len(), 1);
    assert_eq!(state.storage.list_aspas(ca.id).unwrap().len(), 1);
}

#[test]
fn gitops_apply_rejects_uncovered_roa_and_wrong_kind() {
    let (_dir, state) = test_state();
    let bad = xrouteguard::gitops::ConfigDoc {
        kind: "not-xrouteguard".into(),
        version: 1,
        prune: false,
        cas: vec![],
    };
    assert!(xrouteguard::gitops::apply(&state, &bad, "admin").is_err());

    let doc = xrouteguard::gitops::ConfigDoc {
        kind: xrouteguard::gitops::KIND.into(),
        version: 1,
        prune: false,
        cas: vec![xrouteguard::gitops::CaDoc {
            handle: "COV".into(),
            name: None,
            status: None,
            parent_kind: Some("self_signed".into()),
            parent_handle: None,
            resources: Some(res("64700", "203.0.113.0/24")),
            roas: vec![xrouteguard::gitops::RoaDoc {
                asn: 64700,
                prefixes: vec![RoaPrefix {
                    prefix: "198.51.100.0/24".into(), // outside CA resources
                    max_length: None,
                }],
                comment: String::new(),
            }],
            aspas: vec![],
        }],
    };
    let rep = xrouteguard::gitops::apply(&state, &doc, "admin").unwrap();
    assert_eq!(rep.created_cas.len(), 1);
    assert_eq!(rep.added_roas, 0);
    assert_eq!(
        rep.errors.len(),
        1,
        "uncovered ROA must be rejected: {rep:?}"
    );
}

#[test]
fn gitops_prune_removes_undeclared_roas() {
    let (_dir, state) = test_state();
    let root = ta(&state, "P", &res("64500", "10.0.0.0/8"));
    xrouteguard::ca::add_roa(
        &state,
        root.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.1.0.0/16".into(),
            max_length: None,
        }],
        "keep-me",
        "admin",
    )
    .unwrap();
    xrouteguard::ca::add_roa(
        &state,
        root.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.2.0.0/16".into(),
            max_length: None,
        }],
        "drop-me",
        "admin",
    )
    .unwrap();
    assert_eq!(state.storage.list_roas(root.id).unwrap().len(), 2);

    // Export, drop one ROA from the doc, apply with prune.
    let mut doc = xrouteguard::gitops::export(&state).unwrap();
    doc.prune = true;
    let p = doc.cas.iter_mut().find(|c| c.handle == "P").unwrap();
    p.roas.retain(|r| r.prefixes[0].prefix == "10.1.0.0/16");
    let rep = xrouteguard::gitops::apply(&state, &doc, "admin").unwrap();
    assert_eq!(rep.removed_roas, 1);
    let roas = state.storage.list_roas(root.id).unwrap();
    assert_eq!(roas.len(), 1);
    assert_eq!(roas[0].prefixes[0].prefix, "10.1.0.0/16");
}

// ================= delegation portal =================

#[test]
fn delegation_token_lifecycle_and_gate() {
    use xrouteguard::ca::exchange_server as xs;
    let (_dir, state) = test_state();
    let ca = ta(&state, "DLGT", &res("64500", "10.0.0.0/8"));

    // No token yet -> portal closed.
    assert!(xs::delegation_token(&state, ca.id).is_none());
    assert!(xs::delegation_parent(&state, "DLGT", "anything").is_none());

    let tok = xs::set_delegation_token(&state, ca.id).unwrap();
    assert!(tok.starts_with("xrd_"));
    assert_eq!(
        xs::delegation_token(&state, ca.id).as_deref(),
        Some(tok.as_str())
    );

    // Correct key opens; wrong/unknown keys stay closed.
    assert!(xs::delegation_parent(&state, "DLGT", &tok).is_some());
    assert!(xs::delegation_parent(&state, "DLGT", "wrong").is_none());
    assert!(xs::delegation_parent(&state, "NOPE", &tok).is_none());

    // Revoke closes it again.
    xs::clear_delegation_token(&state, ca.id).unwrap();
    assert!(xs::delegation_parent(&state, "DLGT", &tok).is_none());
}

#[test]
fn delegation_parent_rejects_inactive_ca() {
    use xrouteguard::ca::exchange_server as xs;
    let (_dir, state) = test_state();
    let ca = ta(&state, "OFF", &res("64500", "10.0.0.0/8"));
    let tok = xs::set_delegation_token(&state, ca.id).unwrap();
    xrouteguard::ca::set_status(&state, ca.id, CaStatus::Uninitialized, "admin").unwrap();
    assert!(xs::delegation_parent(&state, "OFF", &tok).is_none());
}

// ================= publish targets =================

#[test]
fn publish_effective_targets_merges_legacy_and_list() {
    let mut cfg = Config::default();
    cfg.publish.s3_bucket = "legacy-bucket".into();
    cfg.publish.s3_prefix = "leg/".into();
    cfg.publish.targets = vec![
        PublishTarget {
            name: "cdn".into(),
            bucket: "cdn-bucket".into(),
            prefix: "rpki/".into(),
            endpoint: Some("https://r2.example.com".into()),
            ..Default::default()
        },
        PublishTarget {
            name: String::new(),
            bucket: String::new(), // empty bucket -> skipped
            ..Default::default()
        },
    ];
    let t = cfg.publish.effective_targets();
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].bucket, "legacy-bucket");
    assert_eq!(t[0].prefix, "leg/");
    assert_eq!(t[1].name, "cdn");
    assert_eq!(t[1].endpoint.as_deref(), Some("https://r2.example.com"));

    // No config at all -> no targets.
    assert!(Config::default().publish.effective_targets().is_empty());
}
