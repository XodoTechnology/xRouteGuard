//! RTR (RFC 8210) endpoint tests: notify -> list -> delta lifecycle.

use std::sync::Arc;
use tower::ServiceExt;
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

async fn get_json(state: &Arc<AppState>, uri: &str) -> (u16, serde_json::Value) {
    let app = xrouteguard::rtr::router().with_state(state.clone());
    let req = axum::http::Request::builder()
        .uri(uri)
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let v = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, v)
}

#[tokio::test]
async fn rtr_notify_list_delta() {
    let (_dir, state) = test_state();
    let ca = new_ta(&state, "rtr-ta");

    // Empty VRP set initially.
    let (st, notify) = get_json(&state, "/api/notify").await;
    assert_eq!(st, 200);
    let session = notify["session_id"].as_u64().unwrap() as u32;
    let serial = notify["serial"].as_i64().unwrap();
    assert_eq!(serial, 0);

    let (st, vrps) = get_json(&state, &format!("/api/list/{session}/0")).await;
    assert_eq!(st, 200);
    assert_eq!(vrps.as_array().unwrap().len(), 0);

    // Add a ROA -> serial bumps, delta reports the announce.
    xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.1.0.0/16".into(),
            max_length: Some(24),
        }],
        "",
        "test",
    )
    .unwrap();

    let (_st, notify) = get_json(&state, "/api/notify").await;
    assert_eq!(st, 200);
    let new_serial = notify["serial"].as_i64().unwrap();
    assert!(new_serial > serial);

    let (st, delta) = get_json(
        &state,
        &format!("/api/delta/{session}/{serial}/{}", new_serial),
    )
    .await;
    assert_eq!(st, 200);
    let d = delta["delta"].as_array().unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["action"], "announce");
    assert_eq!(d[0]["payload"]["type"], "ROA");
    assert_eq!(d[0]["payload"]["asn"], 64500);
    assert_eq!(d[0]["payload"]["prefix"], "10.1.0.0/16");
    assert_eq!(d[0]["payload"]["maxLength"], 24);

    // Full list now contains the VRP.
    let (st, vrps) = get_json(&state, &format!("/api/list/{session}/0")).await;
    assert_eq!(st, 200);
    let arr = vrps.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["type"], "ROA");

    // Add an ASPA -> second change.
    xrouteguard::ca::add_aspa(&state, ca.id, 64501, vec![64500, 64502], "", "test").unwrap();
    let (_st, notify) = get_json(&state, "/api/notify").await;
    let serial2 = notify["serial"].as_i64().unwrap();
    assert!(serial2 > new_serial);

    let (st, delta) = get_json(
        &state,
        &format!("/api/delta/{session}/{new_serial}/{serial2}"),
    )
    .await;
    assert_eq!(st, 200);
    let d = delta["delta"].as_array().unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["payload"]["type"], "ASPA");
    assert_eq!(d[0]["payload"]["asn"], 64501);

    // Delete the ROA -> withdraw entry.
    let roas = state.storage.list_roas(ca.id).unwrap();
    xrouteguard::ca::delete_roa(&state, roas[0].id, "test").unwrap();
    let (_st, notify) = get_json(&state, "/api/notify").await;
    let serial3 = notify["serial"].as_i64().unwrap();
    let (st, delta) = get_json(&state, &format!("/api/delta/{session}/{serial2}/{serial3}")).await;
    assert_eq!(st, 200);
    let d = delta["delta"].as_array().unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["action"], "withdraw");
    assert_eq!(d[0]["payload"]["prefix"], "10.1.0.0/16");

    // Up-to-date client gets an empty delta.
    let (st, delta) = get_json(&state, &format!("/api/delta/{session}/{serial3}/{serial3}")).await;
    assert_eq!(st, 200);
    assert_eq!(delta["delta"].as_array().unwrap().len(), 0);

    // Wrong session -> 404 (client resets).
    let (st, _) = get_json(&state, "/api/list/999999/0").await;
    assert_eq!(st, 404);
    let (st, _) = get_json(&state, "/api/delta/999999/0/1").await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn rtr_suspend_withdraws_vrps() {
    let (_dir, state) = test_state();
    let ca = new_ta(&state, "susp-ta");
    xrouteguard::ca::add_roa(
        &state,
        ca.id,
        64500,
        vec![RoaPrefix {
            prefix: "10.2.0.0/16".into(),
            max_length: None,
        }],
        "",
        "test",
    )
    .unwrap();

    let (_st, notify) = get_json(&state, "/api/notify").await;
    let session = notify["session_id"].as_u64().unwrap() as u32;
    let before = notify["serial"].as_i64().unwrap();

    // Suspend -> withdraws logged, list goes empty.
    xrouteguard::ca::set_status(&state, ca.id, CaStatus::Suspended, "test").unwrap();
    let (st, notify2) = get_json(&state, "/api/notify").await;
    assert_eq!(st, 200);
    let after = notify2["serial"].as_i64().unwrap();
    assert!(after > before);

    let (st, vrps) = get_json(&state, &format!("/api/list/{session}/0")).await;
    assert_eq!(st, 200);
    assert_eq!(vrps.as_array().unwrap().len(), 0);

    // Reactivate -> announce again.
    xrouteguard::ca::set_status(&state, ca.id, CaStatus::Active, "test").unwrap();
    let (st, vrps) = get_json(&state, &format!("/api/list/{session}/0")).await;
    assert_eq!(st, 200);
    assert_eq!(vrps.as_array().unwrap().len(), 1);
}
