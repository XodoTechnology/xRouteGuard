//! Audit log access helpers (writes go through `AppState::audit`).

use crate::error::Result;
use crate::model::AuditEntry;
use crate::storage::Storage;

/// Recent audit entries, newest first.
pub fn recent(storage: &Storage, limit: i64) -> Result<Vec<AuditEntry>> {
    storage.list_audit(None, limit)
}

/// Audit entries for one CA.
pub fn for_ca(storage: &Storage, ca_id: i64, limit: i64) -> Result<Vec<AuditEntry>> {
    storage.list_audit(Some(ca_id), limit)
}
