//! Shared application state.

use crate::config::Config;
use crate::crypto::AppSigner;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::model::Ca;
use crate::storage::Storage;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Everything the daemon needs, shared across HTTP handlers and tasks.
pub struct AppState {
    pub config: Arc<Config>,
    pub storage: Arc<Storage>,
    pub signer: Arc<AppSigner>,
    pub metrics: Arc<Metrics>,
    /// CAs marked for republication.
    dirty: Mutex<HashSet<i64>>,
    /// HTTP client for outbound calls (provisioning, webhooks).
    pub http: reqwest::Client,
    /// Process start time (unix secs) for uptime metrics.
    pub started_at: i64,
}

impl AppState {
    pub fn new(config: Arc<Config>, storage: Arc<Storage>) -> Self {
        let signer = Arc::new(AppSigner::new(storage.clone()));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        AppState {
            config,
            storage,
            signer,
            metrics: Arc::new(Metrics::new()),
            dirty: Mutex::new(HashSet::new()),
            http,
            started_at: crate::model::now(),
        }
    }

    /// Mark a CA as needing republication (also persisted for restart resume).
    pub fn mark_dirty(&self, ca_id: i64) {
        self.dirty.lock().unwrap().insert(ca_id);
        let _ = self.storage.set_ca_dirty(ca_id, true);
    }

    /// Reload durable dirty flags from the DB (call once at startup).
    pub fn load_dirty_flags(&self) {
        if let Ok(cas) = self.storage.list_dirty_cas() {
            for ca in cas {
                self.dirty.lock().unwrap().insert(ca.id);
            }
        }
    }

    /// Clear the dirty flag for a CA after a successful publish.
    pub fn clear_dirty(&self, ca_id: i64) {
        self.dirty.lock().unwrap().remove(&ca_id);
        let _ = self.storage.set_ca_dirty(ca_id, false);
    }

    /// Take all currently-dirty CA ids.
    pub fn take_dirty(&self) -> Vec<i64> {
        self.dirty.lock().unwrap().drain().collect()
    }

    /// Fetch a CA by handle or return NotFound.
    pub fn ca_by_handle(&self, handle: &str) -> Result<Ca> {
        self.storage
            .get_ca_by_handle(handle)?
            .ok_or_else(|| Error::NotFound(format!("CA {handle:?} not found")))
    }

    /// Fetch a CA by id or return NotFound.
    pub fn ca_by_id(&self, id: i64) -> Result<Ca> {
        self.storage
            .get_ca(id)?
            .ok_or_else(|| Error::NotFound(format!("CA id {id} not found")))
    }

    /// Record an audit entry (best-effort; errors logged not propagated).
    pub fn audit(&self, ca_id: Option<i64>, user: &str, action: &str, details: &str) {
        if let Err(e) = self.storage.audit(ca_id, user, action, details) {
            tracing::warn!("audit log failed: {e}");
        }
    }

    /// Emit a notification event (persisted; webhook delivery is async).
    pub fn notify(&self, kind: &str, ca_id: Option<i64>, payload: serde_json::Value) {
        let pj = serde_json::to_string(&payload).unwrap_or_default();
        if let Err(e) = self.storage.insert_notification(kind, ca_id, &pj) {
            tracing::warn!("notification persist failed: {e}");
        }
        self.metrics.inc_notification(kind);
    }
}
