//! Shared application state.

use crate::config::Config;
use crate::crypto::AppSigner;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::model::Ca;
use crate::storage::Storage;
use std::collections::{HashMap, HashSet};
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
    /// Failed-login tracking for brute-force throttling:
    /// username -> (consecutive failures, lockout-until unix ts).
    login_attempts: Mutex<HashMap<String, (u32, i64)>>,
    /// HTTP client for outbound calls (provisioning, webhooks).
    pub http: reqwest::Client,
    /// Same as `http` but refuses redirects — for calls to
    /// admin-supplied URLs (webhooks, parent endpoints) where a 3xx to
    /// an internal address would bypass SSRF checks.
    pub http_strict: reqwest::Client,
    /// Process start time (unix secs) for uptime metrics.
    pub started_at: i64,
}

impl AppState {
    pub fn new(config: Arc<Config>, storage: Arc<Storage>) -> Self {
        let backend = match config.signer.backend.as_str() {
            "command" => crate::crypto::KeyBackend::Command {
                program: config.signer.command.clone(),
            },
            _ => crate::crypto::KeyBackend::Db,
        };
        let signer = Arc::new(AppSigner::new(storage.clone(), backend));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let http_strict = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| http.clone());
        AppState {
            config,
            storage,
            signer,
            metrics: Arc::new(Metrics::new()),
            dirty: Mutex::new(HashSet::new()),
            login_attempts: Mutex::new(HashMap::new()),
            http,
            http_strict,
            started_at: crate::model::now(),
        }
    }

    /// Whether session cookies should carry the `Secure` attribute:
    /// explicit config or built-in TLS being configured.
    pub fn secure_cookies(&self) -> bool {
        self.config.secure_cookies || self.config.tls_cert.is_some()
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

    // ---- login throttling ----

    /// Err(seconds remaining) when the username is locked out.
    pub fn login_throttle_check(&self, username: &str) -> std::result::Result<(), i64> {
        let now = crate::model::now();
        let mut m = self.login_attempts.lock().unwrap();
        match m.get(username) {
            Some((fails, locked_until)) if *fails >= 5 && *locked_until > now => {
                Err((*locked_until - now).max(1))
            }
            Some((_, locked_until)) if *locked_until <= now => {
                m.remove(username);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Record a failed login; locks the username for 5 minutes after
    /// 5 consecutive failures. The map is bounded: beyond 10k tracked
    /// usernames, expired entries are reaped and new ones skipped so a
    /// spray of random usernames can't grow memory unboundedly.
    pub fn login_failed(&self, username: &str) {
        let mut m = self.login_attempts.lock().unwrap();
        if !m.contains_key(username) && m.len() >= 10_000 {
            let now = crate::model::now();
            m.retain(|_, (_, until)| *until > now);
            if m.len() >= 10_000 {
                return;
            }
        }
        let e = m.entry(username.to_string()).or_default();
        e.0 += 1;
        if e.0 >= 5 {
            e.1 = crate::model::now() + 300;
        }
    }

    /// Clear the failure counter after a successful login.
    pub fn login_succeeded(&self, username: &str) {
        self.login_attempts.lock().unwrap().remove(username);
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
