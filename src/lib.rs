//! xRouteGuard — self-hosted, open-source RPKI Certificate Authority and
//! publication server.
//!
//! A complete RPKI CA daemon providing:
//! * delegated RPKI CA operations (self-signed TA or parent exchange via
//!   RFC 8183 out-of-band exchange and RFC 6492 provisioning),
//! * ROA management with BGP-announcement-aware suggestions,
//! * an RPKI publication server (HTTPS repository layout + RRDP),
//! * REST API, server-rendered web UI and Prometheus metrics,
//! * scheduled encrypted backups to local disk and S3-compatible storage.

pub mod api;
pub mod app;
pub mod audit;
pub mod backup;
pub mod bgp;
pub mod ca;
pub mod config;
pub mod crypto;
pub mod error;
pub mod gitops;
pub mod metrics;
pub mod model;
pub mod notify;
pub mod publish;
pub mod rtr;
pub mod security;
pub mod storage;
pub mod ui;
pub mod version;

pub use config::Config;
pub use error::{Error, Result};
pub use model::*;
pub use storage::Storage;
