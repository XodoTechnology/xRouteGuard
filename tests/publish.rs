//! End-to-end test: TA bootstrap -> ROA -> publish -> verify repository
//! objects and RRDP files parse correctly.

use std::sync::Arc;
use xrouteguard::app::AppState;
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

fn new_ta(state: &Arc<AppState>, handle: &str) -> Ca {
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
    let res = Resources {
        asn: vec!["64496-64510".into()],
        ipv4: vec!["10.0.0.0/8".into()],
        ipv6: vec!["2001:db8::/32".into()],
    };
    xrouteguard::ca::bootstrap_self_signed(state, ca.id, &res).unwrap()
}

#[test]
fn ta_roa_publish_roundtrip() {
    let (_dir, state) = test_state();
    let ca = new_ta(&state, "test-ta");
    assert_eq!(ca.status, CaStatus::Active);
    assert!(ca.cert_der.is_some());

    // ROA inside covered resources.
    xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64500,
        vec![
            RoaPrefix {
                prefix: "10.1.0.0/16".into(),
                max_length: None,
            },
            RoaPrefix {
                prefix: "2001:db8:1::/48".into(),
                max_length: Some(48),
            },
        ],
        "test roa",
        "test",
    )
    .unwrap();

    // ROA outside covered resources must fail.
    let bad = xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64500,
        vec![RoaPrefix {
            prefix: "192.0.2.0/24".into(),
            max_length: None,
        }],
        "bad",
        "test",
    );
    assert!(bad.is_err(), "uncovered prefix must be rejected");
    let bad_asn = xrouteguard::ca::add_roa(
        &state,
        ca.id,
        65000,
        vec![RoaPrefix {
            prefix: "10.2.0.0/16".into(),
            max_length: None,
        }],
        "bad",
        "test",
    );
    assert!(bad_asn.is_err(), "uncovered ASN must be rejected");

    // ASPA inside covered AS resources.
    xrouteguard::ca::add_aspa(
        &state,
        ca.id,
        64500,
        vec![64501, 64502],
        "test aspa",
        "test",
    )
    .unwrap();
    // Validation failures.
    assert!(xrouteguard::ca::add_aspa(
        &state,
        ca.id,
        64500,
        vec![64501],
        "dup provider set ok",
        "test"
    )
    .is_ok());
    assert!(
        xrouteguard::ca::add_aspa(&state, ca.id, 64500, vec![64501, 64501], "dupes", "test")
            .is_err(),
        "duplicate providers must be rejected"
    );
    assert!(
        xrouteguard::ca::add_aspa(&state, ca.id, 64500, vec![64500], "self provider", "test")
            .is_err(),
        "customer cannot be its own provider"
    );
    assert!(
        xrouteguard::ca::add_aspa(
            &state,
            ca.id,
            65000,
            vec![64501],
            "uncovered customer",
            "test"
        )
        .is_err(),
        "uncovered customer AS must be rejected"
    );
    assert!(
        xrouteguard::ca::add_aspa(
            &state,
            ca.id,
            64503,
            vec![65000],
            "uncovered provider",
            "test"
        )
        .is_err(),
        "uncovered provider AS must be rejected"
    );

    xrouteguard::publish::republish(&state, ca.id).unwrap();

    let dir = state.config.repo_ca_dir("test-ta");
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    for want in ["ca.cer", "crl.der", "manifest.xml"] {
        assert!(
            names.contains(&want.to_string()),
            "missing {want} in {names:?}"
        );
    }
    assert!(names.iter().any(|n| n.ends_with(".asa")), "no ROA file");

    // rrdp files
    let rrdp = dir.join("rrdp");
    assert!(rrdp.join("notification.xml").exists());
    assert!(rrdp.join("snapshot.xml").exists());

    // ---- parse the published objects ----
    use rpki::repository::cert::Cert;
    use rpki::repository::crl::Crl;
    use rpki::repository::manifest::Manifest;
    use rpki::repository::roa::Roa;

    let ca_der = std::fs::read(dir.join("ca.cer")).unwrap();
    let cert = Cert::decode(ca_der.as_slice()).unwrap();
    assert!(!cert.subject_key_identifier().as_slice().is_empty());

    let crl = Crl::decode(std::fs::read(dir.join("crl.der")).unwrap().as_slice()).unwrap();
    let _ = crl;

    let manifest = Manifest::decode(
        std::fs::read(dir.join("manifest.xml")).unwrap().as_slice(),
        true,
    )
    .unwrap();
    let _ = manifest;

    let roa_name = names
        .iter()
        .find(|n| n.starts_with("roa-"))
        .expect("no roa-*.asa published")
        .clone();
    let roa = Roa::decode(std::fs::read(dir.join(&roa_name)).unwrap().as_slice(), true).unwrap();
    assert_eq!(
        roa.content().as_id(),
        rpki::repository::resources::Asn::from_u32(64500)
    );
    assert!(!roa.content().v4_addrs().is_empty());
    assert!(!roa.content().v6_addrs().is_empty());

    // ASPA objects parse and carry the right customer/providers.
    let aspa_names: Vec<String> = names
        .iter()
        .filter(|n| n.starts_with("aspa-"))
        .cloned()
        .collect();
    assert_eq!(aspa_names.len(), 2, "expected 2 ASPAs in {names:?}");
    let mut saw_full = false;
    for name in &aspa_names {
        let aspa = rpki::repository::aspa::Aspa::decode(
            std::fs::read(dir.join(name)).unwrap().as_slice(),
            true,
        )
        .unwrap();
        assert_eq!(
            aspa.content().customer_as(),
            rpki::repository::resources::Asn::from_u32(64500)
        );
        let providers: Vec<u32> = aspa
            .content()
            .provider_as_set()
            .iter()
            .map(|a| a.into_u32())
            .collect();
        if providers == vec![64501, 64502] {
            saw_full = true;
        }
    }
    assert!(saw_full, "no ASPA with providers [64501, 64502]");

    // ---- RRDP: notification + snapshot parse ----
    let notif = rpki::rrdp::NotificationFile::parse(
        std::fs::read(rrdp.join("notification.xml"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let ca_now = state.ca_by_id(ca.id).unwrap();
    assert_eq!(
        notif.session_id().to_string(),
        ca_now.rrdp_session_id.clone().unwrap(),
    );

    let snap =
        rpki::rrdp::Snapshot::parse(std::fs::read(rrdp.join("snapshot.xml")).unwrap().as_slice())
            .unwrap();
    assert!(!snap.elements().is_empty());

    // repo_objects rows recorded
    let objs = state.storage.list_repo_objects(ca.id).unwrap();
    assert!(objs.iter().any(|o| o.kind == "roa"));
    assert!(objs.iter().any(|o| o.kind == "manifest"));
    assert!(objs.iter().any(|o| o.kind == "crl"));

    // dirty flag cleared
    let ca2 = state.ca_by_id(ca.id).unwrap();
    assert!(!ca2.dirty);
}

#[test]
fn ta_rebootstrap_updates_resources() {
    let (_dir, state) = test_state();
    let ca = new_ta(&state, "reboot-ta");

    // Narrow the resources; cert must be re-issued.
    let narrower = Resources {
        asn: vec!["64500".into()],
        ipv4: vec!["10.1.0.0/16".into()],
        ipv6: vec![],
    };
    let ca = xrouteguard::ca::rebootstrap_ta(&state, ca.id, &narrower, "test").unwrap();
    let cert =
        rpki::repository::cert::Cert::decode(ca.cert_der.as_ref().unwrap().as_slice()).unwrap();
    let res = xrouteguard::ca::resources::cert_resources(&cert);
    assert_eq!(res.asn, vec!["64500".to_string()]);
    assert_eq!(res.ipv4, vec!["10.1.0.0/16".to_string()]);
    assert!(res.ipv6.is_empty());

    // Same key is retained (SKI unchanged across re-issue).
    let ski = cert.subject_key_identifier();
    let ca2 = xrouteguard::ca::rebootstrap_ta(
        &state,
        ca.id,
        &Resources {
            asn: vec!["64500-64501".into()],
            ipv4: vec!["10.1.0.0/16".into()],
            ipv6: vec![],
        },
        "test",
    )
    .unwrap();
    let cert2 =
        rpki::repository::cert::Cert::decode(ca2.cert_der.as_ref().unwrap().as_slice()).unwrap();
    assert_eq!(cert2.subject_key_identifier(), ski);

    // Non-TA CAs cannot be re-bootstrapped.
    let child = xrouteguard::ca::create_ca(
        &state,
        &xrouteguard::ca::NewCa {
            handle: "not-ta".into(),
            name: "not-ta".into(),
            repo_rsync_base: None,
            repo_https_base: None,
            parent_kind: Some(ParentKind::Manual),
            parent_ca_id: None,
        },
    )
    .unwrap();
    assert!(
        xrouteguard::ca::rebootstrap_ta(&state, child.id, &narrower, "test").is_err(),
        "non-TA rebootstrap must fail"
    );
}

#[test]
fn rrdp_delta_on_second_publish() {
    let (_dir, state) = test_state();
    let ca = new_ta(&state, "delta-ta");
    xrouteguard::publish::republish(&state, ca.id).unwrap();
    let serial1 = state.ca_by_id(ca.id).unwrap().rrdp_serial;

    // Add a ROA and republish -> delta file with serial serial1+1.
    xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64501,
        vec![RoaPrefix {
            prefix: "10.9.0.0/16".into(),
            max_length: None,
        }],
        "",
        "test",
    )
    .unwrap();
    xrouteguard::publish::republish(&state, ca.id).unwrap();
    let ca2 = state.ca_by_id(ca.id).unwrap();
    assert!(ca2.rrdp_serial > serial1);

    let delta_path = state
        .config
        .repo_ca_dir("delta-ta")
        .join("rrdp")
        .join("delta")
        .join(format!("{}.xml", ca2.rrdp_serial));
    assert!(
        delta_path.exists(),
        "delta file missing: {}",
        delta_path.display()
    );

    let delta = rpki::rrdp::Delta::parse(std::fs::read(&delta_path).unwrap().as_slice()).unwrap();
    assert_eq!(delta.serial(), ca2.rrdp_serial as u64);
    assert!(!delta.elements().is_empty());
}

#[test]
fn exchange_child_request() {
    let (_dir, state) = test_state();
    let ca = xrouteguard::ca::create_ca(
        &state,
        &xrouteguard::ca::NewCa {
            handle: "child".into(),
            name: "child".into(),
            repo_rsync_base: None,
            repo_https_base: None,
            parent_kind: Some(ParentKind::Manual),
            parent_ca_id: None,
        },
    )
    .unwrap();
    let empty = Resources::default();
    let ca = xrouteguard::ca::prepare_exchange(&state, ca.id, &empty).unwrap();
    assert_eq!(ca.status, CaStatus::PendingParent);

    let xml = xrouteguard::ca::exchange::child_request_xml(&state, ca.id).unwrap();
    assert!(xml.contains("child_request"));
    let req = rpki::ca::idexchange::ChildRequest::parse(xml.as_bytes()).unwrap();
    assert_eq!(req.child_handle().name().as_ref(), "child");
}

#[test]
fn crypto_key_roundtrip() {
    use aws_lc_rs::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
    use xrouteguard::crypto;

    let gen = crypto::generate_key().unwrap();
    let kp = crypto::parse_private_key(&gen.private_der).unwrap();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    crypto::parse_public_key(&gen.public_der).unwrap();

    // Sign with the private key, verify with the SPKI public key.
    let msg = b"hello rpki";
    let mut sig = vec![0u8; kp.public_modulus_len()];
    kp.sign(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
        .unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &gen.public_der)
        .verify(msg, &sig)
        .unwrap();
}
