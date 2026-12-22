//! Hierarchy management tests: cross-type allocation tracking, parent
//! deletion guards, and re-parenting (incl. cycle rejection).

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

fn ta(state: &Arc<AppState>, handle: &str, r: &Resources) -> Ca {
    let ca = new_ca(state, handle, ParentKind::SelfSigned, None);
    xrouteguard::ca::bootstrap_self_signed(state, ca.id, r).unwrap()
}

#[test]
fn local_children_cannot_overlap() {
    let (_dir, state) = test_state();
    let parent = ta(&state, "ta", &res("64500-64520", "10.0.0.0/8", ""));

    let c1 = new_ca(&state, "child-1", ParentKind::Local, Some(parent.id));
    xrouteguard::ca::prepare_exchange(&state, c1.id, &res("64500", "10.1.0.0/16", "")).unwrap();

    // Overlapping AS allocation must fail.
    let c2 = new_ca(&state, "child-2", ParentKind::Local, Some(parent.id));
    assert!(
        xrouteguard::ca::prepare_exchange(&state, c2.id, &res("64500", "10.2.0.0/16", "")).is_err(),
        "AS overlap with child-1 must be rejected"
    );

    // Overlapping prefix must fail.
    let c3 = new_ca(&state, "child-3", ParentKind::Local, Some(parent.id));
    assert!(
        xrouteguard::ca::prepare_exchange(&state, c3.id, &res("64505", "10.1.0.0/16", "")).is_err(),
        "prefix overlap with child-1 must be rejected"
    );

    // Disjoint allocation succeeds.
    let c4 = new_ca(&state, "child-4", ParentKind::Local, Some(parent.id));
    xrouteguard::ca::prepare_exchange(&state, c4.id, &res("64510", "10.2.0.0/16", "")).unwrap();
}

/// Drive a child through RFC 8183 until the parent has a pending request
/// and the child holds a CSR (mirrors exchange_server.rs helpers).
fn pending_child_request(state: &Arc<AppState>, parent: &Ca, handle: &str) -> (Ca, i64) {
    let child = new_ca(state, handle, ParentKind::Provisioning, None);
    let req = res("64505", "10.1.0.0/16", "");
    let child = xrouteguard::ca::prepare_exchange(state, child.id, &req).unwrap();
    let xml = xrouteguard::ca::exchange::child_request_xml(state, child.id).unwrap();
    let row =
        xrouteguard::ca::exchange_server::handle_child_request(state, parent.id, &xml, "test")
            .unwrap();
    let resp_xml = String::from_utf8(row.parent_response_xml.clone().unwrap()).unwrap();
    xrouteguard::ca::exchange::import_parent_response(state, child.id, &resp_xml, "test").unwrap();
    let child = state.ca_by_id(child.id).unwrap();
    (child, row.id)
}

#[test]
fn external_allocations_block_local_children() {
    let (_dir, state) = test_state();
    let parent = ta(&state, "ta", &res("64500-64510", "10.0.0.0/8", ""));

    // External child gets 10.1.0.0/16 issued via manual RFC 8183 flow.
    let (ext, req_id) = pending_child_request(&state, &parent, "ext-child");
    let csr = xrouteguard::ca::exchange::csr_der(&state, ext.id).unwrap();
    xrouteguard::ca::exchange_server::issue_request_cert(
        &state,
        req_id,
        &csr,
        &res("64505", "10.1.0.0/16", ""),
        "test",
    )
    .unwrap();

    // A *local* child requesting the same prefix must now fail — the
    // external grant counts toward the parent's allocations.
    let local = new_ca(&state, "local-child", ParentKind::Local, Some(parent.id));
    assert!(
        xrouteguard::ca::prepare_exchange(&state, local.id, &res("64506", "10.1.0.0/16", ""))
            .is_err(),
        "local child must not overlap an issued external child cert"
    );

    // And vice versa: an external request overlapping a local child fails.
    let (ext2, req2_id) = pending_child_request(&state, &parent, "ext-child-2");
    let local2 = new_ca(&state, "local-child-2", ParentKind::Local, Some(parent.id));
    xrouteguard::ca::prepare_exchange(&state, local2.id, &res("64507", "10.5.0.0/16", "")).unwrap();
    let csr2 = xrouteguard::ca::exchange::csr_der(&state, ext2.id).unwrap();
    assert!(
        xrouteguard::ca::exchange_server::issue_request_cert(
            &state,
            req2_id,
            &csr2,
            &res("64508", "10.5.0.0/16", ""),
            "test",
        )
        .is_err(),
        "external issue must not overlap a local child allocation"
    );
}

#[test]
fn delete_parent_with_children_fails() {
    let (_dir, state) = test_state();
    let parent = ta(&state, "ta", &res("64500-64510", "10.0.0.0/8", ""));
    let child = new_ca(&state, "kid", ParentKind::Local, Some(parent.id));
    xrouteguard::ca::prepare_exchange(&state, child.id, &res("64501", "10.1.0.0/16", "")).unwrap();

    let err = xrouteguard::ca::delete_ca(&state, parent.id, "test").unwrap_err();
    assert!(err.to_string().contains("child"), "unexpected: {err}");

    // Delete the child first, then the parent succeeds.
    xrouteguard::ca::delete_ca(&state, child.id, "test").unwrap();
    xrouteguard::ca::delete_ca(&state, parent.id, "test").unwrap();
}

#[test]
fn delete_parent_with_pending_request_fails() {
    let (_dir, state) = test_state();
    let parent = ta(&state, "ta", &res("64500-64510", "10.0.0.0/8", ""));
    let _child = pending_child_request(&state, &parent, "ext");

    let err = xrouteguard::ca::delete_ca(&state, parent.id, "test").unwrap_err();
    assert!(err.to_string().contains("request"), "unexpected: {err}");
}

#[tokio::test]
async fn reparent_local_to_local() {
    let (_dir, state) = test_state();
    let ta1 = ta(&state, "ta-one", &res("64500-64510", "10.0.0.0/8", ""));
    let ta2 = ta(&state, "ta-two", &res("64600-64610", "10.0.0.0/8", ""));

    let child = new_ca(&state, "mover", ParentKind::Local, Some(ta1.id));
    xrouteguard::ca::prepare_exchange(&state, child.id, &res("64501", "10.1.0.0/16", "")).unwrap();

    // Move under ta2 with a fresh allocation covered by ta2's resources.
    let spec = xrouteguard::ca::ReparentSpec {
        parent_kind: ParentKind::Local,
        parent_ca_id: Some(ta2.id),
        service_uri: None,
        requested: Some(res("64601", "10.9.0.0/16", "")),
    };
    let moved = xrouteguard::ca::reparent_ca(&state, child.id, &spec, "test")
        .await
        .unwrap();
    assert_eq!(moved.status, CaStatus::Active);
    assert_eq!(moved.parent_ca_id, Some(ta2.id));
    assert_eq!(
        moved.resources.as_ref().unwrap().asn,
        vec!["64601".to_string()]
    );

    // Previous parent recorded in exchange metadata.
    let info = xrouteguard::ca::exchange::exchange_info(&state, child.id).unwrap();
    let prev = info["prev_parent"].as_str().unwrap_or("");
    assert!(prev.contains("local"), "prev_parent missing: {prev}");

    // Old allocation freed: a sibling can now take 10.1.0.0/16 under ta1.
    let sib = new_ca(&state, "sib", ParentKind::Local, Some(ta1.id));
    xrouteguard::ca::prepare_exchange(&state, sib.id, &res("64502", "10.1.0.0/16", "")).unwrap();
}

#[tokio::test]
async fn reparent_rejects_cycles_and_self() {
    let (_dir, state) = test_state();
    let ta1 = ta(&state, "ta-one", &res("64500-64510", "10.0.0.0/8", ""));
    let child = new_ca(&state, "kid", ParentKind::Local, Some(ta1.id));
    xrouteguard::ca::prepare_exchange(&state, child.id, &res("64501", "10.1.0.0/16", "")).unwrap();

    // Self-parent rejected.
    let spec = xrouteguard::ca::ReparentSpec {
        parent_kind: ParentKind::Local,
        parent_ca_id: Some(child.id),
        service_uri: None,
        requested: None,
    };
    assert!(
        xrouteguard::ca::reparent_ca(&state, child.id, &spec, "test")
            .await
            .is_err()
    );

    // Cycle rejected: making ta1 a child of its own child.
    let spec = xrouteguard::ca::ReparentSpec {
        parent_kind: ParentKind::Local,
        parent_ca_id: Some(child.id),
        service_uri: None,
        requested: Some(res("64500", "10.0.0.0/8", "")),
    };
    assert!(xrouteguard::ca::reparent_ca(&state, ta1.id, &spec, "test")
        .await
        .is_err());
}

#[tokio::test]
async fn reparent_to_manual_restarts_exchange() {
    let (_dir, state) = test_state();
    let parent = ta(&state, "ta", &res("64500-64510", "10.0.0.0/8", ""));
    let child = new_ca(&state, "mover", ParentKind::Local, Some(parent.id));
    xrouteguard::ca::prepare_exchange(&state, child.id, &res("64501", "10.1.0.0/16", "")).unwrap();

    let spec = xrouteguard::ca::ReparentSpec {
        parent_kind: ParentKind::Manual,
        parent_ca_id: None,
        service_uri: None,
        requested: None,
    };
    let moved = xrouteguard::ca::reparent_ca(&state, child.id, &spec, "test")
        .await
        .unwrap();
    assert_eq!(moved.status, CaStatus::PendingParent);
    assert_eq!(moved.parent_kind, Some(ParentKind::Manual));
    assert!(moved.parent_ca_id.is_none());

    // A fresh child request is available for the new parent.
    let xml = xrouteguard::ca::exchange::child_request_xml(&state, child.id).unwrap();
    assert!(xml.contains("child_request"));
}
