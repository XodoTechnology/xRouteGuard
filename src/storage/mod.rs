//! SQLite-backed persistent storage.
//!
//! The database holds CA state, keys (PKCS#8 DER), ROAs, BGP observations,
//! exchange state, published repository objects, audit entries, user
//! accounts, API tokens and backup records.

use crate::error::{Error, Result};
use crate::model::*;
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::path::Path;
use std::sync::Mutex;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS cas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handle TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'uninitialized',
    parent_kind TEXT,
    parent_ca_id INTEGER REFERENCES cas(id) ON DELETE SET NULL,
    key_id INTEGER,
    id_key_id INTEGER,
    cert_der BLOB,
    resources_json TEXT,
    requested_resources_json TEXT,
    repo_rsync_base TEXT NOT NULL,
    repo_https_base TEXT NOT NULL,
    notify_uri TEXT,
    manifest_number INTEGER NOT NULL DEFAULT 0,
    rrdp_session_id TEXT,
    rrdp_serial INTEGER NOT NULL DEFAULT 0,
    rrdp_snapshot_serial INTEGER NOT NULL DEFAULT 0,
    exchange_state TEXT,
    dirty INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    algorithm TEXT NOT NULL DEFAULT 'rsa2048',
    private_key_der BLOB NOT NULL,
    public_key_der BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS roas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ca_id INTEGER NOT NULL REFERENCES cas(id) ON DELETE CASCADE,
    asn INTEGER NOT NULL,
    prefixes_json TEXT NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    ee_serial TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_roas_ca ON roas(ca_id);

CREATE TABLE IF NOT EXISTS aspas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ca_id INTEGER NOT NULL REFERENCES cas(id) ON DELETE CASCADE,
    customer_as INTEGER NOT NULL,
    providers_json TEXT NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    ee_serial TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aspas_ca ON aspas(ca_id);

CREATE TABLE IF NOT EXISTS bgp_announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ca_id INTEGER NOT NULL REFERENCES cas(id) ON DELETE CASCADE,
    prefix TEXT NOT NULL,
    as_path TEXT NOT NULL,
    origin_asn INTEGER NOT NULL,
    peer TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    last_withdrawn INTEGER NOT NULL DEFAULT 0,
    updates INTEGER NOT NULL DEFAULT 1,
    UNIQUE(ca_id, prefix, as_path)
);
CREATE INDEX IF NOT EXISTS idx_bgp_ca ON bgp_announcements(ca_id, prefix);

CREATE TABLE IF NOT EXISTS exchange_state (
    ca_id INTEGER PRIMARY KEY REFERENCES cas(id) ON DELETE CASCADE,
    state_json TEXT NOT NULL DEFAULT '{}',
    idcert_der BLOB,
    child_request_xml BLOB,
    parent_response_xml BLOB,
    service_uri TEXT,
    parent_idcert_der BLOB,
    updated_at INTEGER NOT NULL
);

-- Incoming child exchange requests (this instance acting as parent).
CREATE TABLE IF NOT EXISTS exchange_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_ca_id INTEGER NOT NULL REFERENCES cas(id) ON DELETE CASCADE,
    child_handle TEXT NOT NULL,
    child_idcert_der BLOB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_resources TEXT,
    csr_b64 TEXT,
    cert_der BLOB,
    cert_serial TEXT,
    parent_response_xml BLOB,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exreq_parent ON exchange_requests(parent_ca_id, status);

CREATE TABLE IF NOT EXISTS repo_objects (
    ca_id INTEGER NOT NULL REFERENCES cas(id) ON DELETE CASCADE,
    uri TEXT NOT NULL,
    filename TEXT NOT NULL,
    kind TEXT NOT NULL,
    content_hash BLOB NOT NULL,
    content BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (ca_id, uri)
);

CREATE TABLE IF NOT EXISTS revoked_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ca_id INTEGER NOT NULL REFERENCES cas(id) ON DELETE CASCADE,
    serial TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    UNIQUE(ca_id, serial)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    ca_id INTEGER,
    user TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ca ON audit_log(ca_id, ts);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL,
    last_used INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    ca_id INTEGER,
    payload_json TEXT NOT NULL DEFAULT '{}',
    delivered INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_notif_ts ON notifications(ts);

CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    destination TEXT NOT NULL,
    location TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    encrypted INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error TEXT
);

CREATE TABLE IF NOT EXISTS rtr_changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    action TEXT NOT NULL,
    vrp TEXT NOT NULL
);
"#;

/// Handle to the application database.
pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    /// Open (or create) the database at `path` and run migrations.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        // Lightweight column migrations (no-op if already present).
        let _ =
            conn.execute_batch("ALTER TABLE exchange_requests ADD COLUMN parent_response_xml BLOB");
        let _ = conn.execute_batch(
            "ALTER TABLE bgp_announcements ADD COLUMN last_withdrawn INTEGER NOT NULL DEFAULT 0",
        );
        let _ = conn
            .execute_batch("ALTER TABLE api_tokens ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'");
        Ok(Storage {
            conn: Mutex::new(conn),
        })
    }

    /// In-memory database for tests.
    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        let _ =
            conn.execute_batch("ALTER TABLE exchange_requests ADD COLUMN parent_response_xml BLOB");
        let _ = conn.execute_batch(
            "ALTER TABLE bgp_announcements ADD COLUMN last_withdrawn INTEGER NOT NULL DEFAULT 0",
        );
        Ok(Storage {
            conn: Mutex::new(conn),
        })
    }

    /// Run a closure with exclusive access to the connection.
    pub fn with_conn<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<T>,
    {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| Error::Storage(rusqlite::Error::InvalidQuery))?;
        f(&mut conn).map_err(Error::from)
    }

    // ================= settings =================

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
        })
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO settings(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
            Ok(())
        })
    }

    // ================= CAs =================

    pub fn insert_ca(&self, ca: &Ca) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO cas(handle, name, status, parent_kind, parent_ca_id,
                    key_id, id_key_id, cert_der, resources_json,
                    requested_resources_json, repo_rsync_base, repo_https_base,
                    notify_uri, manifest_number, rrdp_session_id, rrdp_serial,
                    rrdp_snapshot_serial, exchange_state, dirty, created_at, updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
                params![
                    ca.handle, ca.name, ca.status.as_str(),
                    ca.parent_kind.map(|k| k.as_str()), ca.parent_ca_id,
                    ca.key_id, ca.id_key_id, ca.cert_der,
                    ca.resources.as_ref().map(|r| serde_json::to_string(r).unwrap_or_default()),
                    ca.requested_resources.as_ref().map(|r| serde_json::to_string(r).unwrap_or_default()),
                    ca.repo_rsync_base, ca.repo_https_base, ca.notify_uri,
                    ca.manifest_number, ca.rrdp_session_id, ca.rrdp_serial,
                    ca.rrdp_snapshot_serial, ca.exchange_state, ca.dirty,
                    ca.created_at, ca.updated_at,
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn update_ca(&self, ca: &Ca) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "UPDATE cas SET name=?2, status=?3, parent_kind=?4, parent_ca_id=?5,
                    key_id=?6, id_key_id=?7, cert_der=?8, resources_json=?9,
                    requested_resources_json=?10, repo_rsync_base=?11,
                    repo_https_base=?12, notify_uri=?13, manifest_number=?14,
                    rrdp_session_id=?15, rrdp_serial=?16, rrdp_snapshot_serial=?17,
                    exchange_state=?18, dirty=?19, updated_at=?20 WHERE id=?1",
                params![
                    ca.id,
                    ca.name,
                    ca.status.as_str(),
                    ca.parent_kind.map(|k| k.as_str()),
                    ca.parent_ca_id,
                    ca.key_id,
                    ca.id_key_id,
                    ca.cert_der,
                    ca.resources
                        .as_ref()
                        .map(|r| serde_json::to_string(r).unwrap_or_default()),
                    ca.requested_resources
                        .as_ref()
                        .map(|r| serde_json::to_string(r).unwrap_or_default()),
                    ca.repo_rsync_base,
                    ca.repo_https_base,
                    ca.notify_uri,
                    ca.manifest_number,
                    ca.rrdp_session_id,
                    ca.rrdp_serial,
                    ca.rrdp_snapshot_serial,
                    ca.exchange_state,
                    ca.dirty,
                    ca.updated_at,
                ],
            )?;
            Ok(())
        })
    }

    /// Set or clear the durable dirty flag (needs republish).
    pub fn set_ca_dirty(&self, ca_id: i64, dirty: bool) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "UPDATE cas SET dirty=?2, updated_at=?3 WHERE id=?1",
                params![ca_id, dirty as i64, now()],
            )?;
            Ok(())
        })
    }

    /// CAs that need republishing (durable across restarts).
    pub fn list_dirty_cas(&self) -> Result<Vec<Ca>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {} FROM cas WHERE dirty = 1 ORDER BY id",
                CA_COLS
            ))?;
            let rows = stmt.query_map([], ca_from_row)?;
            let rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn delete_ca(&self, id: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute("DELETE FROM cas WHERE id=?1", params![id])?;
            Ok(())
        })
    }

    pub fn get_ca(&self, id: i64) -> Result<Option<Ca>> {
        self.with_conn(|c| {
            c.query_row(
                &format!("SELECT {} FROM cas WHERE id=?1", CA_COLS),
                params![id],
                ca_from_row,
            )
            .optional()
        })
    }

    pub fn get_ca_by_handle(&self, handle: &str) -> Result<Option<Ca>> {
        self.with_conn(|c| {
            c.query_row(
                &format!("SELECT {} FROM cas WHERE handle=?1", CA_COLS),
                params![handle],
                ca_from_row,
            )
            .optional()
        })
    }

    pub fn list_cas(&self) -> Result<Vec<Ca>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(&format!("SELECT {} FROM cas ORDER BY id", CA_COLS))?;
            let rows = stmt
                .query_map([], ca_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// CAs that are active children of `parent_id` (local parentage).
    pub fn list_children(&self, parent_id: i64) -> Result<Vec<Ca>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {} FROM cas WHERE parent_ca_id=?1",
                CA_COLS
            ))?;
            let rows = stmt
                .query_map(params![parent_id], ca_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= keys =================

    pub fn insert_key(&self, kind: &str, private_der: &[u8], public_der: &[u8]) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO keys(kind, private_key_der, public_key_der, created_at)
                 VALUES(?1,?2,?3,?4)",
                params![kind, private_der, public_der, now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn get_key(&self, id: i64) -> Result<Option<KeyRow>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, kind, private_key_der, public_key_der FROM keys WHERE id=?1",
                params![id],
                |r| {
                    Ok(KeyRow {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        private_der: r.get(2)?,
                        public_der: r.get(3)?,
                    })
                },
            )
            .optional()
        })
    }

    // ================= ROAs =================

    pub fn insert_roa(&self, roa: &Roa) -> Result<i64> {
        self.with_conn(|c| {
            let pj = serde_json::to_string(&roa.prefixes).unwrap_or_default();
            c.execute(
                "INSERT INTO roas(ca_id, asn, prefixes_json, comment, ee_serial,
                    created_at, updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    roa.ca_id,
                    roa.asn,
                    pj,
                    roa.comment,
                    roa.ee_serial,
                    roa.created_at,
                    roa.updated_at
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn update_roa(&self, roa: &Roa) -> Result<()> {
        self.with_conn(|c| {
            let pj = serde_json::to_string(&roa.prefixes).unwrap_or_default();
            c.execute(
                "UPDATE roas SET asn=?2, prefixes_json=?3, comment=?4, ee_serial=?5,
                    updated_at=?6 WHERE id=?1",
                params![
                    roa.id,
                    roa.asn,
                    pj,
                    roa.comment,
                    roa.ee_serial,
                    roa.updated_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn delete_roa(&self, id: i64) -> Result<Option<Roa>> {
        let existing = self.get_roa(id)?;
        self.with_conn(|c| {
            c.execute("DELETE FROM roas WHERE id=?1", params![id])?;
            Ok(())
        })?;
        Ok(existing)
    }

    pub fn get_roa(&self, id: i64) -> Result<Option<Roa>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, ca_id, asn, prefixes_json, comment, ee_serial,
                    created_at, updated_at FROM roas WHERE id=?1",
                params![id],
                roa_from_row,
            )
            .optional()
        })
    }

    pub fn list_roas(&self, ca_id: i64) -> Result<Vec<Roa>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ca_id, asn, prefixes_json, comment, ee_serial,
                    created_at, updated_at FROM roas WHERE ca_id=?1
                 ORDER BY asn, id",
            )?;
            let rows = stmt
                .query_map(params![ca_id], roa_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= ASPAs =================

    pub fn insert_aspa(&self, aspa: &Aspa) -> Result<i64> {
        self.with_conn(|c| {
            let pj = serde_json::to_string(&aspa.providers).unwrap_or_default();
            c.execute(
                "INSERT INTO aspas(ca_id, customer_as, providers_json, comment,
                    ee_serial, created_at, updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    aspa.ca_id,
                    aspa.customer_as as i64,
                    pj,
                    aspa.comment,
                    aspa.ee_serial,
                    aspa.created_at,
                    aspa.updated_at
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn update_aspa(&self, aspa: &Aspa) -> Result<()> {
        self.with_conn(|c| {
            let pj = serde_json::to_string(&aspa.providers).unwrap_or_default();
            c.execute(
                "UPDATE aspas SET customer_as=?2, providers_json=?3, comment=?4,
                    ee_serial=?5, updated_at=?6 WHERE id=?1",
                params![
                    aspa.id,
                    aspa.customer_as as i64,
                    pj,
                    aspa.comment,
                    aspa.ee_serial,
                    aspa.updated_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn delete_aspa(&self, id: i64) -> Result<Option<Aspa>> {
        let existing = self.get_aspa(id)?;
        self.with_conn(|c| {
            c.execute("DELETE FROM aspas WHERE id=?1", params![id])?;
            Ok(())
        })?;
        Ok(existing)
    }

    pub fn get_aspa(&self, id: i64) -> Result<Option<Aspa>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, ca_id, customer_as, providers_json, comment, ee_serial,
                    created_at, updated_at FROM aspas WHERE id=?1",
                params![id],
                aspa_from_row,
            )
            .optional()
        })
    }

    pub fn list_aspas(&self, ca_id: i64) -> Result<Vec<Aspa>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ca_id, customer_as, providers_json, comment, ee_serial,
                    created_at, updated_at FROM aspas WHERE ca_id=?1
                 ORDER BY customer_as, id",
            )?;
            let rows = stmt
                .query_map(params![ca_id], aspa_from_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= BGP announcements =================

    /// Insert or bump an announcement.
    pub fn upsert_announcement(
        &self,
        ca_id: i64,
        prefix: &str,
        as_path: &str,
        origin_asn: u32,
        peer: &str,
    ) -> Result<()> {
        self.with_conn(|c| {
            let t = now();
            c.execute(
                "INSERT INTO bgp_announcements(ca_id, prefix, as_path, origin_asn,
                    peer, first_seen, last_seen, updates)
                 VALUES(?1,?2,?3,?4,?5,?6,?6,1)
                 ON CONFLICT(ca_id, prefix, as_path) DO UPDATE SET
                    last_seen=excluded.last_seen, updates=updates+1,
                    peer=excluded.peer, origin_asn=excluded.origin_asn",
                params![ca_id, prefix, as_path, origin_asn, peer, t],
            )?;
            // A fresh announcement clears any stale withdrawal mark.
            c.execute(
                "UPDATE bgp_announcements SET last_withdrawn=0
                 WHERE ca_id=?1 AND prefix=?2 AND as_path=?3",
                params![ca_id, prefix, as_path],
            )?;
            Ok(())
        })
    }

    pub fn list_announcements(&self, ca_id: i64, limit: i64) -> Result<Vec<BgpAnnouncement>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ca_id, prefix, as_path, origin_asn, peer,
                    first_seen, last_seen, last_withdrawn, updates
                 FROM bgp_announcements WHERE ca_id=?1
                 ORDER BY last_seen DESC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![ca_id, limit], |r| {
                    Ok(BgpAnnouncement {
                        id: r.get(0)?,
                        ca_id: r.get(1)?,
                        prefix: r.get(2)?,
                        as_path: r.get(3)?,
                        origin_asn: r.get(4)?,
                        peer: r.get(5)?,
                        first_seen: r.get(6)?,
                        last_seen: r.get(7)?,
                        last_withdrawn: r.get(8)?,
                        updates: r.get(9)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn count_announcements(&self, ca_id: i64) -> Result<i64> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM bgp_announcements WHERE ca_id=?1",
                params![ca_id],
                |r| r.get(0),
            )
        })
    }

    pub fn clear_announcements(&self, ca_id: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "DELETE FROM bgp_announcements WHERE ca_id=?1",
                params![ca_id],
            )?;
            Ok(())
        })
    }

    /// Mark announcements of `prefix` seen from `peer` under `ca_id` as
    /// withdrawn at `ts`. Withdrawals are per-peer in BGP, so only rows
    /// last seen from that peer are touched.
    pub fn mark_withdrawn(&self, ca_id: i64, prefix: &str, peer: &str, ts: i64) -> Result<usize> {
        self.with_conn(|c| {
            c.execute(
                "UPDATE bgp_announcements SET last_withdrawn=?4
                 WHERE ca_id=?1 AND prefix=?2 AND peer=?3",
                params![ca_id, prefix, peer, ts],
            )
        })
    }

    /// Keep only the `keep` most recently seen announcements for a CA.
    pub fn prune_announcements(&self, ca_id: i64, keep: i64) -> Result<usize> {
        self.with_conn(|c| {
            c.execute(
                "DELETE FROM bgp_announcements WHERE ca_id=?1 AND id NOT IN (
                    SELECT id FROM bgp_announcements WHERE ca_id=?1
                    ORDER BY last_seen DESC LIMIT ?2)",
                params![ca_id, keep],
            )
        })
    }

    // ================= exchange state =================

    pub fn get_exchange(&self, ca_id: i64) -> Result<Option<ExchangeState>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT state_json, idcert_der, child_request_xml,
                    parent_response_xml, service_uri, parent_idcert_der
                 FROM exchange_state WHERE ca_id=?1",
                params![ca_id],
                |r| {
                    Ok(ExchangeState {
                        state_json: r.get(0)?,
                        idcert_der: r.get(1)?,
                        child_request_xml: r.get(2)?,
                        parent_response_xml: r.get(3)?,
                        service_uri: r.get(4)?,
                        parent_idcert_der: r.get(5)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn put_exchange(&self, ca_id: i64, ex: &ExchangeState) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO exchange_state(ca_id, state_json, idcert_der,
                    child_request_xml, parent_response_xml, service_uri,
                    parent_idcert_der, updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(ca_id) DO UPDATE SET
                    state_json=excluded.state_json,
                    idcert_der=excluded.idcert_der,
                    child_request_xml=excluded.child_request_xml,
                    parent_response_xml=excluded.parent_response_xml,
                    service_uri=excluded.service_uri,
                    parent_idcert_der=excluded.parent_idcert_der,
                    updated_at=excluded.updated_at",
                params![
                    ca_id,
                    ex.state_json,
                    ex.idcert_der,
                    ex.child_request_xml,
                    ex.parent_response_xml,
                    ex.service_uri,
                    ex.parent_idcert_der,
                    now()
                ],
            )?;
            Ok(())
        })
    }

    // ================= exchange requests (parent side) =================

    pub fn insert_exchange_request(
        &self,
        parent_ca_id: i64,
        child_handle: &str,
        child_idcert_der: &[u8],
    ) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO exchange_requests(parent_ca_id, child_handle,
                    child_idcert_der, status, created_at, updated_at)
                 VALUES(?1,?2,?3,'pending',?4,?4)",
                params![parent_ca_id, child_handle, child_idcert_der, now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn get_exchange_request(&self, id: i64) -> Result<Option<ExchangeRequest>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, parent_ca_id, child_handle, child_idcert_der, status,
                    requested_resources, csr_b64, cert_der, cert_serial, parent_response_xml,
                    created_at, updated_at
                 FROM exchange_requests WHERE id=?1",
                params![id],
                exchange_request_row,
            )
            .optional()
        })
    }

    pub fn list_exchange_requests(
        &self,
        parent_ca_id: i64,
        status: Option<&str>,
    ) -> Result<Vec<ExchangeRequest>> {
        const COLS: &str = "id, parent_ca_id, child_handle, child_idcert_der, status,
            requested_resources, csr_b64, cert_der, cert_serial, parent_response_xml,
            created_at, updated_at";
        self.with_conn(|c| {
            let rows = match status {
                Some(s) => {
                    let mut stmt = c.prepare(&format!(
                        "SELECT {COLS} FROM exchange_requests
                         WHERE parent_ca_id=?1 AND status=?2 ORDER BY id"
                    ))?;
                    let v = stmt
                        .query_map(params![parent_ca_id, s], exchange_request_row)?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    v
                }
                None => {
                    let mut stmt = c.prepare(&format!(
                        "SELECT {COLS} FROM exchange_requests
                         WHERE parent_ca_id=?1 ORDER BY id"
                    ))?;
                    let v = stmt
                        .query_map(params![parent_ca_id], exchange_request_row)?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    v
                }
            };
            Ok(rows)
        })
    }

    /// Find a request by parent + child handle, optionally filtered by status.
    pub fn find_exchange_request(
        &self,
        parent_ca_id: i64,
        child_handle: &str,
        status: Option<&str>,
    ) -> Result<Option<ExchangeRequest>> {
        self.with_conn(|c| {
            let sql = if status.is_some() {
                "SELECT id, parent_ca_id, child_handle, child_idcert_der, status,
                    requested_resources, csr_b64, cert_der, cert_serial, parent_response_xml,
                    created_at, updated_at
                 FROM exchange_requests
                 WHERE parent_ca_id=?1 AND child_handle=?2 AND status=?3
                 ORDER BY id DESC LIMIT 1"
            } else {
                "SELECT id, parent_ca_id, child_handle, child_idcert_der, status,
                    requested_resources, csr_b64, cert_der, cert_serial, parent_response_xml,
                    created_at, updated_at
                 FROM exchange_requests
                 WHERE parent_ca_id=?1 AND child_handle=?2
                 ORDER BY id DESC LIMIT 1"
            };
            let mut stmt = c.prepare(sql)?;
            let row = match status {
                Some(s) => stmt
                    .query_row(params![parent_ca_id, child_handle, s], exchange_request_row)
                    .optional()?,
                None => stmt
                    .query_row(params![parent_ca_id, child_handle], exchange_request_row)
                    .optional()?,
            };
            Ok(row)
        })
    }

    /// Issued child certs for a parent (for publication + provisioning list).
    pub fn list_issued_child_certs(&self, parent_ca_id: i64) -> Result<Vec<ExchangeRequest>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, parent_ca_id, child_handle, child_idcert_der, status,
                    requested_resources, csr_b64, cert_der, cert_serial, parent_response_xml,
                    created_at, updated_at
                 FROM exchange_requests
                 WHERE parent_ca_id=?1 AND status='issued' AND cert_der IS NOT NULL",
            )?;
            let rows = stmt.query_map(params![parent_ca_id], exchange_request_row)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
        })
    }

    pub fn update_exchange_request(&self, req: &ExchangeRequest) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "UPDATE exchange_requests SET status=?2, requested_resources=?3,
                    csr_b64=?4, cert_der=?5, cert_serial=?6,
                    parent_response_xml=?7, updated_at=?8
                 WHERE id=?1",
                params![
                    req.id,
                    req.status,
                    req.requested_resources,
                    req.csr_b64,
                    req.cert_der,
                    req.cert_serial,
                    req.parent_response_xml,
                    now()
                ],
            )?;
            Ok(())
        })
    }

    // ================= repo objects =================

    /// Replace the full published object set for a CA (used on republish).
    pub fn replace_repo_objects(&self, ca_id: i64, objects: &[RepoObject]) -> Result<()> {
        self.with_conn(|c| {
            c.execute("DELETE FROM repo_objects WHERE ca_id=?1", params![ca_id])?;
            for o in objects {
                c.execute(
                    "INSERT INTO repo_objects(ca_id, uri, filename, kind,
                        content_hash, content, updated_at)
                     VALUES(?1,?2,?3,?4,?5,?6,?7)",
                    params![
                        ca_id,
                        o.uri,
                        o.filename,
                        o.kind,
                        o.content_hash,
                        o.content,
                        o.updated_at
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Upsert a single repo object (RRDP delta tracking).
    pub fn upsert_repo_object(&self, o: &RepoObject) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO repo_objects(ca_id, uri, filename, kind,
                    content_hash, content, updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(ca_id, uri) DO UPDATE SET
                    filename=excluded.filename, kind=excluded.kind,
                    content_hash=excluded.content_hash, content=excluded.content,
                    updated_at=excluded.updated_at",
                params![
                    o.ca_id,
                    o.uri,
                    o.filename,
                    o.kind,
                    o.content_hash,
                    o.content,
                    o.updated_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn delete_repo_object(&self, ca_id: i64, uri: &str) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "DELETE FROM repo_objects WHERE ca_id=?1 AND uri=?2",
                params![ca_id, uri],
            )?;
            Ok(())
        })
    }

    pub fn list_repo_objects(&self, ca_id: i64) -> Result<Vec<RepoObject>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT ca_id, uri, filename, kind, content_hash, content,
                    updated_at FROM repo_objects WHERE ca_id=?1
                 ORDER BY filename",
            )?;
            let rows = stmt
                .query_map(params![ca_id], |r| {
                    Ok(RepoObject {
                        ca_id: r.get(0)?,
                        uri: r.get(1)?,
                        filename: r.get(2)?,
                        kind: r.get(3)?,
                        content_hash: r.get(4)?,
                        content: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= revoked certs =================

    pub fn add_revoked(&self, ca_id: i64, serial: &str, reason: &str) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO revoked_certs(ca_id, serial, revoked_at, reason)
                 VALUES(?1,?2,?3,?4)
                 ON CONFLICT(ca_id, serial) DO NOTHING",
                params![ca_id, serial, now(), reason],
            )?;
            Ok(())
        })
    }

    pub fn list_revoked(&self, ca_id: i64) -> Result<Vec<RevokedCert>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT ca_id, serial, revoked_at, reason
                 FROM revoked_certs WHERE ca_id=?1 ORDER BY revoked_at",
            )?;
            let rows = stmt
                .query_map(params![ca_id], |r| {
                    Ok(RevokedCert {
                        ca_id: r.get(0)?,
                        serial: r.get(1)?,
                        revoked_at: r.get(2)?,
                        reason: r.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= audit =================

    pub fn audit(&self, ca_id: Option<i64>, user: &str, action: &str, details: &str) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO audit_log(ts, ca_id, user, action, details)
                 VALUES(?1,?2,?3,?4,?5)",
                params![now(), ca_id, user, action, details],
            )?;
            Ok(())
        })
    }

    pub fn list_audit(&self, ca_id: Option<i64>, limit: i64) -> Result<Vec<AuditEntry>> {
        self.with_conn(|c| {
            let (sql, p): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) = match ca_id {
                Some(id) => (
                    "SELECT id, ts, ca_id, user, action, details
                         FROM audit_log WHERE ca_id=?1 ORDER BY ts DESC LIMIT ?2",
                    vec![Box::new(id), Box::new(limit)],
                ),
                None => (
                    "SELECT id, ts, ca_id, user, action, details
                         FROM audit_log ORDER BY ts DESC LIMIT ?1",
                    vec![Box::new(limit)],
                ),
            };
            let mut stmt = c.prepare(sql)?;
            let params_refs: Vec<&dyn rusqlite::types::ToSql> =
                p.iter().map(|b| b.as_ref()).collect();
            let rows = stmt
                .query_map(params_refs.as_slice(), |r| {
                    Ok(AuditEntry {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        ca_id: r.get(2)?,
                        user: r.get(3)?,
                        action: r.get(4)?,
                        details: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= users =================

    pub fn insert_user(&self, username: &str, password_hash: &str, role: &str) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO users(username, password_hash, role, created_at)
                 VALUES(?1,?2,?3,?4)",
                params![username, password_hash, role, now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn get_user_by_name(&self, username: &str) -> Result<Option<UserRow>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, username, password_hash, role, created_at
                 FROM users WHERE username=?1",
                params![username],
                |r| {
                    Ok(UserRow {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        role: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn get_user(&self, id: i64) -> Result<Option<UserRow>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, username, password_hash, role, created_at
                 FROM users WHERE id=?1",
                params![id],
                |r| {
                    Ok(UserRow {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        role: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn list_users(&self) -> Result<Vec<UserAccount>> {
        self.with_conn(|c| {
            let mut stmt =
                c.prepare("SELECT id, username, role, created_at FROM users ORDER BY id")?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(UserAccount {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        role: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn delete_user(&self, id: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute("DELETE FROM users WHERE id=?1", params![id])?;
            Ok(())
        })
    }

    /// Set a user's password hash and invalidate all their sessions
    /// (a password change must log out existing sessions).
    pub fn update_user_password(&self, id: i64, password_hash: &str) -> Result<bool> {
        self.with_conn(|c| {
            let n = c.execute(
                "UPDATE users SET password_hash=?2 WHERE id=?1",
                params![id, password_hash],
            )?;
            if n > 0 {
                c.execute("DELETE FROM sessions WHERE user_id=?1", params![id])?;
            }
            Ok(n > 0)
        })
    }

    // ================= sessions =================

    pub fn create_session(&self, token_hash: &str, user_id: i64, expires_at: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO sessions(token_hash, user_id, created_at, expires_at)
                 VALUES(?1,?2,?3,?4)",
                params![token_hash, user_id, now(), expires_at],
            )?;
            Ok(())
        })
    }

    pub fn get_session(&self, token_hash: &str) -> Result<Option<SessionRow>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT token_hash, user_id, created_at, expires_at
                 FROM sessions WHERE token_hash=?1",
                params![token_hash],
                |r| {
                    Ok(SessionRow {
                        token_hash: r.get(0)?,
                        user_id: r.get(1)?,
                        created_at: r.get(2)?,
                        expires_at: r.get(3)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "DELETE FROM sessions WHERE token_hash=?1",
                params![token_hash],
            )?;
            Ok(())
        })
    }

    pub fn delete_expired_sessions(&self) -> Result<()> {
        self.with_conn(|c| {
            c.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now()])?;
            Ok(())
        })
    }

    // ================= API tokens =================

    pub fn insert_token(&self, name: &str, token_hash: &str, role: &str) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO api_tokens(name, token_hash, role, created_at)
                 VALUES(?1,?2,?3,?4)",
                params![name, token_hash, role, now()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn get_token_by_hash(&self, token_hash: &str) -> Result<Option<ApiTokenRow>> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, name, token_hash, role, created_at, last_used, revoked,
                    substr(token_hash,1,8)
                 FROM api_tokens WHERE token_hash=?1 AND revoked=0",
                params![token_hash],
                |r| {
                    Ok(ApiTokenRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        token_hash: r.get(2)?,
                        role: r.get(3)?,
                        created_at: r.get(4)?,
                        last_used: r.get(5)?,
                        revoked: r.get(6)?,
                        prefix: r.get(7)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn touch_token(&self, id: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "UPDATE api_tokens SET last_used=?2 WHERE id=?1",
                params![id, now()],
            )?;
            Ok(())
        })
    }

    pub fn list_tokens(&self) -> Result<Vec<ApiToken>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, name, role, created_at, last_used, substr(token_hash,1,8)
                 FROM api_tokens WHERE revoked=0 ORDER BY id",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(ApiToken {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        role: r.get(2)?,
                        created_at: r.get(3)?,
                        last_used: r.get(4)?,
                        prefix: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn revoke_token(&self, id: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute("UPDATE api_tokens SET revoked=1 WHERE id=?1", params![id])?;
            Ok(())
        })
    }

    // ================= notifications =================

    pub fn insert_notification(
        &self,
        kind: &str,
        ca_id: Option<i64>,
        payload: &str,
    ) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO notifications(ts, kind, ca_id, payload_json)
                 VALUES(?1,?2,?3,?4)",
                params![now(), kind, ca_id, payload],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn mark_notification_delivered(&self, id: i64) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "UPDATE notifications SET delivered=1 WHERE id=?1",
                params![id],
            )?;
            Ok(())
        })
    }

    /// Recent notifications regardless of delivery state (UI/API).
    pub fn recent_notifications(&self, limit: i64) -> Result<Vec<NotificationRow>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ts, kind, ca_id, payload_json, delivered FROM notifications
                 ORDER BY ts DESC LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit], |r| {
                    Ok(NotificationRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        kind: r.get(2)?,
                        ca_id: r.get(3)?,
                        payload_json: r.get(4)?,
                        delivered: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn undelivered_notifications(&self, limit: i64) -> Result<Vec<NotificationRow>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ts, kind, ca_id, payload_json, delivered FROM notifications
                 WHERE delivered=0 ORDER BY ts LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit], |r| {
                    Ok(NotificationRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        kind: r.get(2)?,
                        ca_id: r.get(3)?,
                        payload_json: r.get(4)?,
                        delivered: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    // ================= backups =================

    pub fn insert_backup(
        &self,
        destination: &str,
        location: &str,
        size: i64,
        encrypted: bool,
        status: &str,
        error: Option<&str>,
    ) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO backups(ts, destination, location, size_bytes,
                    encrypted, status, error)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    now(),
                    destination,
                    location,
                    size,
                    encrypted as i64,
                    status,
                    error
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    pub fn list_backups(&self, limit: i64) -> Result<Vec<BackupRow>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ts, destination, location, size_bytes, encrypted,
                    status, error FROM backups ORDER BY ts DESC LIMIT ?1",
            )?;
            let rows = stmt
                .query_map(params![limit], |r| {
                    Ok(BackupRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        destination: r.get(2)?,
                        location: r.get(3)?,
                        size_bytes: r.get(4)?,
                        encrypted: r.get::<_, i64>(5)? != 0,
                        status: r.get(6)?,
                        error: r.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    pub fn get_backup(&self, id: i64) -> Result<Option<BackupRow>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ts, destination, location, size_bytes, encrypted,
                    status, error FROM backups WHERE id=?1",
            )?;
            let row = stmt
                .query_row(params![id], |r| {
                    Ok(BackupRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        destination: r.get(2)?,
                        location: r.get(3)?,
                        size_bytes: r.get(4)?,
                        encrypted: r.get::<_, i64>(5)? != 0,
                        status: r.get(6)?,
                        error: r.get(7)?,
                    })
                })
                .optional()?;
            Ok(row)
        })
    }

    // ================= RTR change log =================

    /// Append an RTR change entry; returns its serial (`seq`).
    pub fn insert_rtr_change(&self, action: &str, vrp_json: &str) -> Result<i64> {
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO rtr_changes(ts, action, vrp) VALUES(?1,?2,?3)",
                params![now(), action, vrp_json],
            )?;
            let seq = c.last_insert_rowid();
            // Retain only the most recent entries so deltas stay servable.
            c.execute(
                "DELETE FROM rtr_changes WHERE seq < (SELECT MAX(seq) FROM rtr_changes) - 100000",
                [],
            )?;
            Ok(seq)
        })
    }

    /// All changes with `seq > after`, oldest first.
    pub fn rtr_changes_since(&self, after: i64) -> Result<Vec<(i64, String, String)>> {
        self.with_conn(|c| {
            let mut stmt =
                c.prepare("SELECT seq, action, vrp FROM rtr_changes WHERE seq > ?1 ORDER BY seq")?;
            let rows = stmt
                .query_map(params![after], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
    }

    /// Oldest and newest retained serials (None when the log is empty).
    pub fn rtr_change_bounds(&self) -> Result<(Option<i64>, Option<i64>)> {
        self.with_conn(|c| {
            let min: Option<i64> =
                c.query_row("SELECT MIN(seq) FROM rtr_changes", [], |r| r.get(0))?;
            let max: Option<i64> =
                c.query_row("SELECT MAX(seq) FROM rtr_changes", [], |r| r.get(0))?;
            Ok((min, max))
        })
    }

    // ================= misc =================

    /// A consistent snapshot of the database written to `dest_path`.
    /// Uses `VACUUM INTO` which produces a compact, consistent copy.
    pub fn vacuum_into(&self, dest_path: &Path) -> Result<()> {
        self.with_conn(|c| {
            c.execute(
                "VACUUM INTO ?1",
                params![dest_path.to_string_lossy().to_string()],
            )?;
            Ok(())
        })
    }

    /// Count rows for metrics.
    pub fn count(&self, table: &str) -> Result<i64> {
        // table names are internal constants only
        let sql = format!("SELECT COUNT(*) FROM {table}");
        self.with_conn(|c| c.query_row(&sql, [], |r| r.get(0)))
    }
}

const CA_COLS: &str = "id, handle, name, status, parent_kind, parent_ca_id,
    key_id, id_key_id, cert_der, resources_json, requested_resources_json,
    repo_rsync_base, repo_https_base, notify_uri, manifest_number,
    rrdp_session_id, rrdp_serial, rrdp_snapshot_serial, exchange_state, dirty,
    created_at, updated_at";

fn ca_from_row(row: &Row) -> rusqlite::Result<Ca> {
    let resources_json: Option<String> = row.get(9)?;
    let req_json: Option<String> = row.get(10)?;
    Ok(Ca {
        id: row.get(0)?,
        handle: row.get(1)?,
        name: row.get(2)?,
        status: CaStatus::parse(&row.get::<_, String>(3)?).unwrap_or(CaStatus::Uninitialized),
        parent_kind: row
            .get::<_, Option<String>>(4)?
            .and_then(|s| ParentKind::parse(&s)),
        parent_ca_id: row.get(5)?,
        key_id: row.get(6)?,
        id_key_id: row.get(7)?,
        cert_der: row.get(8)?,
        resources: resources_json.and_then(|s| serde_json::from_str(&s).ok()),
        requested_resources: req_json.and_then(|s| serde_json::from_str(&s).ok()),
        repo_rsync_base: row.get(11)?,
        repo_https_base: row.get(12)?,
        notify_uri: row.get(13)?,
        manifest_number: row.get(14)?,
        rrdp_session_id: row.get(15)?,
        rrdp_serial: row.get(16)?,
        rrdp_snapshot_serial: row.get(17)?,
        exchange_state: row.get(18)?,
        dirty: row.get(19)?,
        created_at: row.get(20)?,
        updated_at: row.get(21)?,
    })
}

fn roa_from_row(row: &Row) -> rusqlite::Result<Roa> {
    let pj: String = row.get(3)?;
    Ok(Roa {
        id: row.get(0)?,
        ca_id: row.get(1)?,
        asn: row.get::<_, i64>(2)? as u32,
        prefixes: serde_json::from_str(&pj).unwrap_or_default(),
        comment: row.get(4)?,
        ee_serial: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn aspa_from_row(row: &Row) -> rusqlite::Result<Aspa> {
    let pj: String = row.get(3)?;
    Ok(Aspa {
        id: row.get(0)?,
        ca_id: row.get(1)?,
        customer_as: row.get::<_, i64>(2)? as u32,
        providers: serde_json::from_str(&pj).unwrap_or_default(),
        comment: row.get(4)?,
        ee_serial: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn exchange_request_row(row: &Row) -> rusqlite::Result<ExchangeRequest> {
    Ok(ExchangeRequest {
        id: row.get(0)?,
        parent_ca_id: row.get(1)?,
        child_handle: row.get(2)?,
        child_idcert_der: row.get(3)?,
        status: row.get(4)?,
        requested_resources: row.get(5)?,
        csr_b64: row.get(6)?,
        cert_der: row.get(7)?,
        cert_serial: row.get(8)?,
        parent_response_xml: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

/// Row types that don't fit the domain structs.
#[derive(Clone, Debug)]
pub struct KeyRow {
    pub id: i64,
    pub kind: String,
    pub private_der: Vec<u8>,
    pub public_der: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct ExchangeState {
    pub state_json: String,
    pub idcert_der: Option<Vec<u8>>,
    pub child_request_xml: Option<Vec<u8>>,
    pub parent_response_xml: Option<Vec<u8>>,
    pub service_uri: Option<String>,
    pub parent_idcert_der: Option<Vec<u8>>,
}

/// An incoming RFC 8183/6492 child request received by this instance
/// acting as a parent CA.
#[derive(Clone, Debug)]
pub struct ExchangeRequest {
    pub id: i64,
    pub parent_ca_id: i64,
    pub child_handle: String,
    pub child_idcert_der: Vec<u8>,
    /// pending | approved | rejected | issued | revoked
    pub status: String,
    /// JSON-encoded requested resources (optional).
    pub requested_resources: Option<String>,
    /// base64 DER of the child's CSR once received.
    pub csr_b64: Option<String>,
    /// DER of the issued child certificate.
    pub cert_der: Option<Vec<u8>>,
    /// Hex serial of the issued cert (for CRL revocation).
    pub cert_serial: Option<String>,
    /// RFC 8183 parent_response XML sent to the child.
    pub parent_response_xml: Option<Vec<u8>>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct SessionRow {
    pub token_hash: String,
    pub user_id: i64,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Debug)]
pub struct ApiTokenRow {
    pub id: i64,
    pub name: String,
    pub token_hash: String,
    pub role: String,
    pub created_at: i64,
    pub last_used: Option<i64>,
    pub revoked: i64,
    pub prefix: String,
}

#[derive(Clone, Debug)]
pub struct NotificationRow {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub ca_id: Option<i64>,
    pub payload_json: String,
    pub delivered: bool,
}

#[derive(Clone, Debug)]
pub struct BackupRow {
    pub id: i64,
    pub ts: i64,
    pub destination: String,
    pub location: String,
    pub size_bytes: i64,
    pub encrypted: bool,
    pub status: String,
    pub error: Option<String>,
}
