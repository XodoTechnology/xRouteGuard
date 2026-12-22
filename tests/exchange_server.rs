//! Parent-side exchange tests: RFC 8183 child_request -> parent_response,
//! manual CSR issuance, and RFC 6492 provisioning list/issue/revoke
//! exercised in-process against `exchange_server::handle_provisioning`.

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

fn new_ca(state: &Arc<AppState>, handle: &str, kind: ParentKind, parent: Option<i64>) -> Ca {
    xrouteguard::ca::create_ca(
        state,
        &xrouteguard::ca::NewCa {
            handle: handle.into(),
            name: handle.into(),
            repo_rsync_base: None,
            repo_https_base: None,
            parent_kind: Some(kind),
            parent_ca_id: parent,
        },
    )
    .unwrap()
}

fn parent_ta(state: &Arc<AppState>) -> Ca {
    let ca = new_ca(state, "parent-ta", ParentKind::SelfSigned, None);
    let res = Resources {
        asn: vec!["64500-64510".into()],
        ipv4: vec!["10.0.0.0/8".into()],
        ipv6: vec![],
    };
    xrouteguard::ca::bootstrap_self_signed(state, ca.id, &res).unwrap()
}

/// Drive a child CA through RFC 8183 up to the point where the parent has
/// a pending request and the child has a CSR.
fn child_request_exchange(state: &Arc<AppState>, parent: &Ca, child_handle: &str) -> Ca {
    let child = new_ca(state, child_handle, ParentKind::Provisioning, None);
    let req = Resources {
        asn: vec!["64505".into()],
        ipv4: vec!["10.1.0.0/16".into()],
        ipv6: vec![],
    };
    let child = xrouteguard::ca::prepare_exchange(state, child.id, &req).unwrap();

    // Child -> parent: child_request XML.
    let xml = xrouteguard::ca::exchange::child_request_xml(state, child.id).unwrap();
    let req_row =
        xrouteguard::ca::exchange_server::handle_child_request(state, parent.id, &xml, "test")
            .unwrap();
    assert_eq!(req_row.status, "pending");
    assert!(req_row.parent_response_xml.is_some());

    // Parent -> child: parent_response XML.
    let resp_xml = String::from_utf8(req_row.parent_response_xml.clone().unwrap()).unwrap();
    let resp = rpki::ca::idexchange::ParentResponse::parse(resp_xml.as_bytes()).unwrap();
    assert_eq!(resp.parent_handle().name().as_ref(), "parent-ta");
    assert_eq!(resp.child_handle().name().as_ref(), child_handle);

    xrouteguard::ca::exchange::import_parent_response(state, child.id, &resp_xml, "test").unwrap();
    state.ca_by_id(child.id).unwrap()
}

#[test]
fn manual_exchange_roundtrip() {
    let (_dir, state) = test_state();
    let parent = parent_ta(&state);
    let child = child_request_exchange(&state, &parent, "child-a");

    // Parent issues from the child's CSR with an allocated subset.
    let csr_der = xrouteguard::ca::exchange::csr_der(&state, child.id).unwrap();
    let resources = Resources {
        asn: vec!["64505".into()],
        ipv4: vec!["10.1.0.0/16".into()],
        ipv6: vec![],
    };
    let reqs = xrouteguard::ca::exchange_server::list_requests(&state, parent.id, None).unwrap();
    let req_id = reqs[0].id;
    let cert_der = xrouteguard::ca::exchange_server::issue_request_cert(
        &state, req_id, &csr_der, &resources, "test",
    )
    .unwrap();

    // Child imports the cert and becomes active.
    let child = xrouteguard::ca::exchange::import_cert(&state, child.id, cert_der, "test").unwrap();
    assert_eq!(child.status, CaStatus::Active);

    // Over-allocation must fail.
    let child2 = child_request_exchange(&state, &parent, "child-b");
    let csr2 = xrouteguard::ca::exchange::csr_der(&state, child2.id).unwrap();
    let reqs2 = xrouteguard::ca::exchange_server::list_requests(&state, parent.id, None).unwrap();
    let req2_id = reqs2
        .iter()
        .find(|r| r.child_handle == "child-b")
        .unwrap()
        .id;
    let too_much = Resources {
        asn: vec![],
        ipv4: vec!["10.0.0.0/8".into()], // bigger than child's /16 request but within parent — allowed actually
        ipv6: vec![],
    };
    // 10.0.0.0/8 IS covered by parent, so this succeeds; use something outside instead:
    let outside = Resources {
        asn: vec![],
        ipv4: vec!["172.16.0.0/12".into()],
        ipv6: vec![],
    };
    assert!(
        xrouteguard::ca::exchange_server::issue_request_cert(
            &state, req2_id, &csr2, &outside, "test",
        )
        .is_err(),
        "allocation outside parent resources must fail"
    );
    let _ = too_much;

    // Publish parent: external child cert appears as xchild-*.cer.
    xrouteguard::publish::republish(&state, parent.id).unwrap();
    let dir = state.config.repo_ca_dir("parent-ta");
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        names.iter().any(|n| n.starts_with("xchild-child-a-")),
        "missing published child cert in {names:?}"
    );
}

#[tokio::test]
async fn provisioning_roundtrip() {
    let (_dir, state) = test_state();
    let parent = parent_ta(&state);
    let child = child_request_exchange(&state, &parent, "child-p");

    // --- list ---
    let list_cms = provisioning_cms(
        &state,
        child.id,
        rpki::ca::provisioning::Message::list(sender(&child.handle), recipient(&parent.handle)),
    );
    let resp = call_provisioning(&state, &parent.handle, &list_cms).await;
    let classes = match resp.into_message().into_payload() {
        rpki::ca::provisioning::Payload::ListResponse(l) => l,
        other => panic!("expected list response, got {:?}", payload_name(&other)),
    };
    assert_eq!(classes.classes().len(), 1);
    assert_eq!(classes.classes()[0].class_name().as_ref(), "0");

    // --- issue ---
    let csr_der = xrouteguard::ca::exchange::csr_der(&state, child.id).unwrap();
    let csr = rpki::ca::csr::RpkiCaCsr::decode(csr_der.as_slice()).unwrap();
    let mut limit = rpki::ca::provisioning::RequestResourceLimit::new();
    let mut v4 = rpki::repository::resources::IpBlocksBuilder::new();
    v4.push(xrouteguard::ca::resources::parse_v4_block("10.2.0.0/16").unwrap());
    limit.with_ipv4(rpki::repository::resources::Ipv4Blocks::from(v4.finalize()));
    let mut asn_lim = rpki::repository::resources::AsBlocksBuilder::new();
    asn_lim.push(xrouteguard::ca::resources::parse_as_block("64507").unwrap());
    limit.with_asn(asn_lim.finalize());

    let issue_cms = provisioning_cms(
        &state,
        child.id,
        rpki::ca::provisioning::Message::issue(
            sender(&child.handle),
            recipient(&parent.handle),
            rpki::ca::provisioning::IssuanceRequest::new(
                rpki::ca::provisioning::ResourceClassName::from("0".to_string()),
                limit,
                csr,
            ),
        ),
    );
    let resp = call_provisioning(&state, &parent.handle, &issue_cms).await;
    let issuance = match resp.into_message().into_payload() {
        rpki::ca::provisioning::Payload::IssueResponse(i) => i,
        other => panic!("expected issue response, got {:?}", payload_name(&other)),
    };
    let cert = issuance.into_issued().cert().clone();
    let der = cert.to_captured().into_bytes().to_vec();

    // Child imports the provisioned cert.
    let child = xrouteguard::ca::exchange::import_cert(&state, child.id, der, "test").unwrap();
    assert_eq!(child.status, CaStatus::Active);

    // Second issue with the SAME key must be rejected (key reuse).
    let csr_der2 = xrouteguard::ca::exchange::csr_der(&state, child.id).unwrap();
    let csr2 = rpki::ca::csr::RpkiCaCsr::decode(csr_der2.as_slice()).unwrap();
    let mut limit2 = rpki::ca::provisioning::RequestResourceLimit::new();
    let mut v4b = rpki::repository::resources::IpBlocksBuilder::new();
    v4b.push(xrouteguard::ca::resources::parse_v4_block("10.3.0.0/16").unwrap());
    limit2.with_ipv4(rpki::repository::resources::Ipv4Blocks::from(
        v4b.finalize(),
    ));
    let issue2 = provisioning_cms(
        &state,
        child.id,
        rpki::ca::provisioning::Message::issue(
            sender(&child.handle),
            recipient(&parent.handle),
            rpki::ca::provisioning::IssuanceRequest::new(
                rpki::ca::provisioning::ResourceClassName::from("0".to_string()),
                limit2,
                csr2,
            ),
        ),
    );
    let resp2 = call_provisioning(&state, &parent.handle, &issue2).await;
    match resp2.into_message().into_payload() {
        rpki::ca::provisioning::Payload::ErrorResponse(e) => {
            assert_eq!(
                e.status(),
                1204,
                "expected key-reuse error, got {}",
                e.status()
            );
        }
        _ => panic!("expected error response for key reuse"),
    }

    // --- revoke ---
    let key = state
        .signer
        .public_key(child.key_id.unwrap())
        .unwrap()
        .key_identifier();
    let revoke_cms = provisioning_cms(
        &state,
        child.id,
        rpki::ca::provisioning::Message::revoke(
            sender(&child.handle),
            recipient(&parent.handle),
            rpki::ca::provisioning::RevocationRequest::new(
                rpki::ca::provisioning::ResourceClassName::from("0".to_string()),
                key,
            ),
        ),
    );
    let resp3 = call_provisioning(&state, &parent.handle, &revoke_cms).await;
    match resp3.into_message().into_payload() {
        rpki::ca::provisioning::Payload::RevokeResponse(_) => {}
        other => panic!("expected revoke response, got {:?}", payload_name(&other)),
    }

    // Request row is revoked; cert drops out of publication.
    let reqs = xrouteguard::ca::exchange_server::list_requests(&state, parent.id, None).unwrap();
    let row = reqs.iter().find(|r| r.child_handle == "child-p").unwrap();
    assert_eq!(row.status, "revoked");
    xrouteguard::publish::republish(&state, parent.id).unwrap();
    let names: Vec<String> = std::fs::read_dir(state.config.repo_ca_dir("parent-ta"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        !names.iter().any(|n| n.contains("child-p")),
        "revoked cert still published: {names:?}"
    );
}

// ---------- helpers ----------

fn sender(handle: &str) -> rpki::ca::idexchange::SenderHandle {
    rpki::ca::idexchange::SenderHandle::new(Arc::from(handle))
}

fn recipient(handle: &str) -> rpki::ca::idexchange::RecipientHandle {
    rpki::ca::idexchange::RecipientHandle::new(Arc::from(handle))
}

fn provisioning_cms(
    state: &Arc<AppState>,
    ca_id: i64,
    msg: rpki::ca::provisioning::Message,
) -> Vec<u8> {
    let ca = state.ca_by_id(ca_id).unwrap();
    let id_key = ca.id_key_id.unwrap();
    rpki::ca::provisioning::ProvisioningCms::create(msg, &id_key, state.signer.as_ref())
        .unwrap()
        .to_bytes()
        .to_vec()
}

async fn call_provisioning(
    state: &Arc<AppState>,
    parent_handle: &str,
    body: &[u8],
) -> rpki::ca::provisioning::ProvisioningCms {
    let bytes = xrouteguard::ca::exchange_server::handle_provisioning(state, parent_handle, body)
        .await
        .unwrap();
    let cms = rpki::ca::provisioning::ProvisioningCms::decode(&bytes).unwrap();
    // Validate the response against the parent's IdCert public key.
    let parent = state.ca_by_handle(parent_handle).unwrap();
    let idcert_der = xrouteguard::ca::exchange_server::id_cert_der(state, parent.id).unwrap();
    let idcert = rpki::ca::idcert::IdCert::decode(idcert_der.as_slice()).unwrap();
    cms.validate(idcert.public_key()).unwrap();
    cms
}

fn payload_name(p: &rpki::ca::provisioning::Payload) -> &'static str {
    match p {
        rpki::ca::provisioning::Payload::List => "list",
        rpki::ca::provisioning::Payload::ListResponse(_) => "list_response",
        rpki::ca::provisioning::Payload::Issue(_) => "issue",
        rpki::ca::provisioning::Payload::IssueResponse(_) => "issue_response",
        rpki::ca::provisioning::Payload::Revoke(_) => "revoke",
        rpki::ca::provisioning::Payload::RevokeResponse(_) => "revoke_response",
        rpki::ca::provisioning::Payload::ErrorResponse(_) => "error_response",
    }
}
