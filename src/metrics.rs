//! Prometheus metrics.
//!
//! Metrics are rendered in the Prometheus text exposition format. All
//! values are cheap to compute on scrape — no background aggregation.

use crate::model::now;
use crate::storage::Storage;
use std::collections::HashMap;
use std::sync::Mutex;

/// Mutable counters that can't be derived from the DB.
#[derive(Default)]
struct Counters {
    /// Notifications emitted, by kind.
    notifications: HashMap<String, u64>,
    /// ROA delta counters are derived from DB; keep publish counters here.
    publishes: u64,
    publish_errors: u64,
    remote_publishes: u64,
    remote_publish_errors: u64,
    bgp_messages: u64,
    http_requests: u64,
}

/// Metrics registry.
pub struct Metrics {
    started_at: i64,
    version: String,
    /// Git commit the binary was built from.
    git_sha: String,
    counters: Mutex<Counters>,
    /// Last publish timestamp per CA handle.
    last_publish: Mutex<HashMap<String, i64>>,
    /// CA statuses cached for the info metric (handle -> status).
    ca_status: Mutex<HashMap<String, String>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Metrics {
            started_at: now(),
            version: crate::version::version(),
            git_sha: env!("XRG_GIT_SHA").to_string(),
            counters: Mutex::new(Counters::default()),
            last_publish: Mutex::new(HashMap::new()),
            ca_status: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_ca_status(&self, handle: &str, status: &str) {
        self.ca_status
            .lock()
            .unwrap()
            .insert(handle.to_string(), status.to_string());
    }

    pub fn note_publish(&self, handle: &str, ok: bool) {
        let mut c = self.counters.lock().unwrap();
        if ok {
            c.publishes += 1;
        } else {
            c.publish_errors += 1;
        }
        drop(c);
        self.last_publish
            .lock()
            .unwrap()
            .insert(handle.to_string(), now());
    }

    pub fn inc_notification(&self, kind: &str) {
        *self
            .counters
            .lock()
            .unwrap()
            .notifications
            .entry(kind.to_string())
            .or_default() += 1;
    }

    pub fn inc_bgp_message(&self) {
        self.counters.lock().unwrap().bgp_messages += 1;
    }

    pub fn inc_http_request(&self) {
        self.counters.lock().unwrap().http_requests += 1;
    }

    pub fn note_remote_publish(&self, ok: bool) {
        let mut c = self.counters.lock().unwrap();
        if ok {
            c.remote_publishes += 1;
        } else {
            c.remote_publish_errors += 1;
        }
    }

    /// Render the `/metrics` exposition.
    pub fn render(&self, storage: &Storage, config: &crate::config::Config) -> String {
        let mut out = String::with_capacity(8192);
        let c = self.counters.lock().unwrap();

        out.push_str("# HELP xrg_server_start_timestamp_seconds Unix timestamp of server start.\n");
        out.push_str("# TYPE xrg_server_start_timestamp_seconds gauge\n");
        out.push_str(&format!(
            "xrg_server_start_timestamp_seconds {}\n",
            self.started_at
        ));

        out.push_str("# HELP xrg_uptime_seconds Server uptime in seconds.\n");
        out.push_str("# TYPE xrg_uptime_seconds gauge\n");
        out.push_str(&format!("xrg_uptime_seconds {}\n", now() - self.started_at));

        out.push_str("# HELP xrg_version_info Build version info.\n");
        out.push_str("# TYPE xrg_version_info gauge\n");
        out.push_str(&format!(
            "xrg_version_info{{version=\"{}\",git_sha=\"{}\"}} 1\n",
            self.version, self.git_sha
        ));

        out.push_str("# HELP xrg_publish_total Repository publish attempts.\n");
        out.push_str("# TYPE xrg_publish_total counter\n");
        out.push_str(&format!("xrg_publish_total {}\n", c.publishes));
        out.push_str("# HELP xrg_publish_errors_total Failed repository publishes.\n");
        out.push_str("# TYPE xrg_publish_errors_total counter\n");
        out.push_str(&format!("xrg_publish_errors_total {}\n", c.publish_errors));
        out.push_str("# HELP xrg_remote_publish_total Remote (object-store) publishes.\n");
        out.push_str("# TYPE xrg_remote_publish_total counter\n");
        out.push_str(&format!(
            "xrg_remote_publish_total {}\n",
            c.remote_publishes
        ));
        out.push_str("# HELP xrg_remote_publish_errors_total Failed remote publishes.\n");
        out.push_str("# TYPE xrg_remote_publish_errors_total counter\n");
        out.push_str(&format!(
            "xrg_remote_publish_errors_total {}\n",
            c.remote_publish_errors
        ));

        out.push_str("# HELP xrg_bgp_messages_total BGP update messages processed.\n");
        out.push_str("# TYPE xrg_bgp_messages_total counter\n");
        out.push_str(&format!("xrg_bgp_messages_total {}\n", c.bgp_messages));

        out.push_str("# HELP xrg_http_requests_total HTTP requests served.\n");
        out.push_str("# TYPE xrg_http_requests_total counter\n");
        out.push_str(&format!("xrg_http_requests_total {}\n", c.http_requests));

        for (kind, n) in &c.notifications {
            out.push_str("# HELP xrg_notifications_total Notifications emitted by kind.\n");
            out.push_str("# TYPE xrg_notifications_total counter\n");
            out.push_str(&format!(
                "xrg_notifications_total{{kind=\"{}\"}} {}\n",
                kind, n
            ));
        }
        drop(c);

        // Per-CA gauges.
        if let Ok(cas) = storage.list_cas() {
            let statuses = self.ca_status.lock().unwrap().clone();
            let last_pub = self.last_publish.lock().unwrap().clone();
            out.push_str("# HELP xrg_ca_info CA status (1 = matches status label).\n");
            out.push_str("# TYPE xrg_ca_info gauge\n");
            for ca in &cas {
                let status = statuses
                    .get(&ca.handle)
                    .cloned()
                    .unwrap_or_else(|| ca.status.as_str().to_string());
                for s in [
                    "uninitialized",
                    "bootstrapping",
                    "pending_parent",
                    "active",
                    "suspended",
                ] {
                    let v = if s == status { 1 } else { 0 };
                    out.push_str(&format!(
                        "xrg_ca_info{{ca=\"{}\",status=\"{}\"}} {}\n",
                        ca.handle, s, v
                    ));
                }
            }

            out.push_str("# HELP xrg_ca_cert_not_after_seconds CA certificate expiry (unix ts).\n");
            out.push_str("# TYPE xrg_ca_cert_not_after_seconds gauge\n");
            out.push_str("# HELP xrg_ca_roas Number of ROAs per CA.\n");
            out.push_str("# TYPE xrg_ca_roas gauge\n");
            out.push_str("# HELP xrg_ca_announcements BGP announcements stored per CA.\n");
            out.push_str("# TYPE xrg_ca_announcements gauge\n");
            out.push_str("# HELP xrg_ca_published_objects Published repository objects per CA.\n");
            out.push_str("# TYPE xrg_ca_published_objects gauge\n");
            out.push_str(
                "# HELP xrg_ca_last_publish_timestamp_seconds Last successful publish (unix ts).\n",
            );
            out.push_str("# TYPE xrg_ca_last_publish_timestamp_seconds gauge\n");

            for ca in &cas {
                if let Some(der) = &ca.cert_der {
                    if let Ok(cert) = rpki::repository::cert::Cert::decode(der.as_slice()) {
                        let na = cert.validity().not_after().timestamp();
                        out.push_str(&format!(
                            "xrg_ca_cert_not_after_seconds{{ca=\"{}\"}} {}\n",
                            ca.handle, na
                        ));
                    }
                }
                if let Ok(roas) = storage.list_roas(ca.id) {
                    out.push_str(&format!(
                        "xrg_ca_roas{{ca=\"{}\"}} {}\n",
                        ca.handle,
                        roas.len()
                    ));
                }
                if let Ok(n) = storage.count_announcements(ca.id) {
                    out.push_str(&format!(
                        "xrg_ca_announcements{{ca=\"{}\"}} {}\n",
                        ca.handle, n
                    ));
                }
                if let Ok(objs) = storage.list_repo_objects(ca.id) {
                    out.push_str(&format!(
                        "xrg_ca_published_objects{{ca=\"{}\"}} {}\n",
                        ca.handle,
                        objs.len()
                    ));
                }
                if let Some(ts) = last_pub.get(&ca.handle) {
                    out.push_str(&format!(
                        "xrg_ca_last_publish_timestamp_seconds{{ca=\"{}\"}} {}\n",
                        ca.handle, ts
                    ));
                }
            }
        }

        out.push_str(
            "# HELP xrg_backup_last_success_timestamp_seconds Last successful backup (unix ts).\n",
        );
        out.push_str("# TYPE xrg_backup_last_success_timestamp_seconds gauge\n");
        if let Ok(backups) = storage.list_backups(1) {
            if let Some(b) = backups.iter().find(|b| b.status == "ok") {
                out.push_str(&format!(
                    "xrg_backup_last_success_timestamp_seconds {}\n",
                    b.ts
                ));
            }
        }

        let _ = config;
        out
    }
}
