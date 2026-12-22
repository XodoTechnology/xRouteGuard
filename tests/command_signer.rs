//! Command signer backend test: CA keys are generated/signed by an external
//! helper process instead of the local aws-lc-rs keys.

use std::sync::Arc;
use xrouteguard::app::AppState;
use xrouteguard::config::Config;
use xrouteguard::model::*;
use xrouteguard::storage::Storage;

#[test]
fn command_signer_publish_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let keydir = dir.path().join("signer-keys");
    std::env::set_var("XR_SIGNER_KEYDIR", &keydir);

    // Locate the example helper relative to the crate root (test CWD).
    let helper = std::env::current_dir()
        .unwrap()
        .join("examples/signer-command.sh");
    assert!(helper.exists(), "helper script missing: {helper:?}");

    let cfg = Config {
        data_dir: dir.path().to_path_buf(),
        repo_https_base: "https://rpki.test/rpki".into(),
        repo_rsync_base: "rsync://rpki.test/rpki".into(),
        signer: xrouteguard::config::SignerConfig {
            backend: "command".into(),
            command: helper.to_string_lossy().to_string(),
        },
        ..Default::default()
    };
    cfg.ensure_dirs().unwrap();
    let storage = Arc::new(Storage::open(&cfg.db_path()).unwrap());
    let state = Arc::new(AppState::new(Arc::new(cfg), storage));

    let ca = xrouteguard::ca::create_ca(
        &state,
        &xrouteguard::ca::NewCa {
            handle: "cmd-ta".into(),
            name: "cmd-ta".into(),
            repo_rsync_base: None,
            repo_https_base: None,
            parent_kind: Some(ParentKind::SelfSigned),
            parent_ca_id: None,
        },
    )
    .unwrap();
    let res = Resources {
        asn: vec!["64500-64510".into()],
        ipv4: vec!["10.0.0.0/8".into()],
        ipv6: vec![],
    };
    let ca = xrouteguard::ca::bootstrap_self_signed(&state, ca.id, &res).unwrap();
    assert_eq!(ca.status, CaStatus::Active);
    assert!(ca.cert_der.is_some());

    // The stored "private key" must be the opaque command reference, not
    // PKCS#8 material.
    let key = state.storage.get_key(ca.key_id.unwrap()).unwrap().unwrap();
    let reference = String::from_utf8(key.private_der.clone()).unwrap();
    assert!(reference.starts_with("xrg-ca-"), "bad key_ref: {reference}");
    // And the PEM file must exist under the keydir.
    assert!(keydir.join(format!("{reference}.pem")).exists());

    // ROA + publish exercises `sign` through the helper for every object.
    xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.9.0.0/16".into(),
            max_length: None,
        }],
        "",
        "test",
    )
    .unwrap();
    xrouteguard::publish::republish(&state, ca.id).unwrap();

    let repo = state.config.repo_ca_dir("cmd-ta");
    assert!(repo.join("ca.cer").exists());
    assert!(repo.join("manifest.xml").exists());
    let roas: Vec<_> = std::fs::read_dir(&repo)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("roa-") && n.ends_with(".asa"))
        .collect();
    assert_eq!(roas.len(), 1, "ROA object not published: {roas:?}");
}
