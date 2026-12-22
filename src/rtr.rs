//! RTR server (RFC 8210): HTTPS+JSON endpoints serving the VRP set
//! (ROAs + ASPAs) to relying parties such as Routinator and OctoRPKI.
//!
//! Endpoints (unauthenticated, mounted on the main listener):
//! * `GET /api/notify` — session id, current serial, retry/expire timers
//! * `GET /api/list/{session}/{serial}` — full VRP snapshot (JSON array)
//! * `GET /api/delta/{session}/{serial}/{notify_serial}` — changes since
//!   the client's serial
//!
//! Every ROA/ASPA mutation appends entries to the `rtr_changes` table;
//! `seq` doubles as the RTR serial. Clients whose serial predates the
//! retained log get a 404 and reset via `/api/list`.

use crate::app::AppState;
use crate::error::{Error, Result};
use crate::model::{Aspa, CaStatus, Roa};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;

const SESSION_KEY: &str = "rtr.session_id";
const RETRY_SECS: u64 = 600;
const EXPIRE_SECS: u64 = 7200;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/notify", get(notify))
        .route("/api/list/{session}/{serial}", get(list))
        .route("/api/delta/{session}/{serial}/{notify_serial}", get(delta))
}

// ================= VRP model =================

/// VRPs derived from a ROA: one entry per prefix.
fn roa_vrps(roa: &Roa) -> Vec<Value> {
    roa.prefixes
        .iter()
        .map(|p| {
            let mut v = json!({
                "asn": roa.asn,
                "prefix": p.prefix,
                "type": "ROA",
            });
            if let Some(ml) = p.max_length {
                v["maxLength"] = json!(ml);
            }
            v
        })
        .collect()
}

/// VRP derived from an ASPA (RFC 8897).
fn aspa_vrp(aspa: &Aspa) -> Value {
    json!({
        "asn": aspa.customer_as,
        "providers": aspa.providers,
        "type": "ASPA",
    })
}

// ================= change recording =================

fn record(state: &AppState, action: &str, vrps: &[Value]) {
    for vrp in vrps {
        if let Err(e) = state.storage.insert_rtr_change(action, &vrp.to_string()) {
            tracing::warn!("rtr change log insert failed: {e}");
        }
    }
}

/// Record announces for a newly added ROA.
pub fn announce_roa(state: &AppState, roa: &Roa) {
    record(state, "announce", &roa_vrps(roa));
}

/// Record withdraws for a deleted ROA.
pub fn withdraw_roa(state: &AppState, roa: &Roa) {
    record(state, "withdraw", &roa_vrps(roa));
}

/// Record an announce for a newly added ASPA.
pub fn announce_aspa(state: &AppState, aspa: &Aspa) {
    record(state, "announce", &[aspa_vrp(aspa)]);
}

/// Record a withdraw for a deleted ASPA.
pub fn withdraw_aspa(state: &AppState, aspa: &Aspa) {
    record(state, "withdraw", &[aspa_vrp(aspa)]);
}

/// Withdraw (or announce) every VRP belonging to a CA — used when a CA is
/// deleted or its status leaves/enters `active`.
pub fn set_ca_vrps(state: &AppState, ca_id: i64, announce: bool) {
    let action = if announce { "announce" } else { "withdraw" };
    if let Ok(roas) = state.storage.list_roas(ca_id) {
        for roa in &roas {
            record(state, action, &roa_vrps(roa));
        }
    }
    if let Ok(aspas) = state.storage.list_aspas(ca_id) {
        for aspa in &aspas {
            record(state, action, &[aspa_vrp(aspa)]);
        }
    }
}

// ================= snapshot =================

/// The full current VRP set: ROAs + ASPAs of all *active* CAs.
fn current_vrps(state: &AppState) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for ca in state.storage.list_cas()? {
        if ca.status != CaStatus::Active {
            continue;
        }
        for roa in state.storage.list_roas(ca.id)? {
            out.extend(roa_vrps(&roa));
        }
        for aspa in state.storage.list_aspas(ca.id)? {
            out.push(aspa_vrp(&aspa));
        }
    }
    Ok(out)
}

fn session_id(state: &AppState) -> Result<u32> {
    if let Some(s) = state.storage.get_setting(SESSION_KEY)? {
        if let Ok(id) = s.parse::<u32>() {
            return Ok(id);
        }
    }
    // First use: mint a random session id and persist it.
    let id = rand_u32();
    state.storage.set_setting(SESSION_KEY, &id.to_string())?;
    Ok(id)
}

fn rand_u32() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // xor-fold with pid for a cheap unique-enough session id.
    let pid = std::process::id() as u64;
    ((nanos ^ pid.rotate_left(17)) & 0xffff_ffff) as u32
}

fn current_serial(state: &AppState) -> Result<i64> {
    Ok(state.storage.rtr_change_bounds()?.1.unwrap_or(0))
}

fn rfc3339_now() -> String {
    chrono::Utc::now().to_rfc3339()
}

// ================= handlers =================

async fn notify(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let sid = session_id(&state)?;
    let serial = current_serial(&state)?;
    Ok(Json(json!({
        "session_id": sid,
        "serial": serial,
        "retry": RETRY_SECS,
        "expire": EXPIRE_SECS,
    })))
}

async fn list(
    State(state): State<Arc<AppState>>,
    Path((session, _serial)): Path<(u32, i64)>,
) -> ApiResult<Response> {
    if session != session_id(&state)? {
        return Err(not_found_err());
    }
    let vrps = current_vrps(&state)?;
    Ok(Json(vrps).into_response())
}

async fn delta(
    State(state): State<Arc<AppState>>,
    Path((session, serial, notify_serial)): Path<(u32, i64, i64)>,
) -> ApiResult<Response> {
    let sid = session_id(&state)?;
    if session != sid {
        return Err(not_found_err());
    }
    let (min, max) = state.storage.rtr_change_bounds()?;
    let current = max.unwrap_or(0);
    // Client is up to date: empty delta.
    if serial >= current {
        return Ok(Json(json!({
            "session_id": sid,
            "serial": current,
            "notifySerial": notify_serial,
            "time": rfc3339_now(),
            "delta": [],
        }))
        .into_response());
    }
    // Delta no longer retained → client must reset.
    if let Some(oldest) = min {
        if serial < oldest - 1 {
            return Err(not_found_err());
        }
    }
    let changes = state.storage.rtr_changes_since(serial)?;
    let delta: Vec<Value> = changes
        .iter()
        .filter_map(|(_seq, action, vrp)| {
            let vrp: Value = serde_json::from_str(vrp).ok()?;
            Some(json!({"action": action, "payload": vrp}))
        })
        .collect();
    Ok(Json(json!({
        "session_id": sid,
        "serial": current,
        "notifySerial": notify_serial,
        "time": rfc3339_now(),
        "delta": delta,
    }))
    .into_response())
}

// ================= error plumbing =================

type ApiResult<T> = std::result::Result<T, RtrError>;

struct RtrError {
    status: StatusCode,
    message: String,
}

impl RtrError {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        RtrError {
            status,
            message: msg.into(),
        }
    }
}

fn not_found_err() -> RtrError {
    RtrError::new(StatusCode::NOT_FOUND, "unknown session or serial too old")
}

impl From<Error> for RtrError {
    fn from(e: Error) -> Self {
        RtrError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

impl IntoResponse for RtrError {
    fn into_response(self) -> Response {
        (self.status, self.message).into_response()
    }
}
