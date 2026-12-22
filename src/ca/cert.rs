//! X.509 resource certificate construction (self-signed TA and issued
//! child certificates) on top of `rpki::repository::cert::TbsCert`.

use crate::ca::resources;
use crate::error::{Error, Result};
use crate::model::{Ca, Resources};
use chrono::TimeDelta;
use rpki::crypto::keys::PublicKey;
use rpki::crypto::signer::Signer;
use rpki::repository::cert::{Cert, KeyUsage, Overclaim, TbsCert};
use rpki::repository::resources::{AsResources, IpResources};
use rpki::repository::x509::{Name, Serial, Time, Validity};
use rpki::uri::{Https, Rsync};

/// Repository URI helpers for a CA's publication point.
#[derive(Clone, Debug)]
pub struct RepoUris {
    /// rsync base of the CA's repo dir, e.g. `rsync://host/mod/ca`.
    pub rsync_base: String,
    /// https base of the CA's repo dir.
    pub https_base: String,
    /// RRDP notification URI (https).
    pub notify_uri: String,
}

impl RepoUris {
    pub fn for_ca(cfg_https_base: &str, cfg_rsync_base: &str, handle: &str) -> Self {
        RepoUris {
            rsync_base: join_uri(cfg_rsync_base, handle),
            https_base: join_uri(cfg_https_base, handle),
            notify_uri: format!("{}/rrdp/notification.xml", join_uri(cfg_https_base, handle)),
        }
    }

    pub fn rsync(&self, path: &str) -> Result<Rsync> {
        Rsync::from_string(format!("{}/{path}", self.rsync_base.trim_end_matches('/')))
            .map_err(|e| Error::crypto(format!("bad rsync URI: {e}")))
    }

    pub fn https(&self, path: &str) -> Result<Https> {
        Https::from_string(format!("{}/{path}", self.https_base.trim_end_matches('/')))
            .map_err(|e| Error::crypto(format!("bad https URI: {e}")))
    }

    /// `rsync://.../ca.cer`
    pub fn ca_cert(&self) -> Result<Rsync> {
        self.rsync("ca.cer")
    }
    /// `rsync://.../crl.der`
    pub fn crl(&self) -> Result<Rsync> {
        self.rsync("crl.der")
    }
    /// `rsync://.../manifest.xml`
    pub fn manifest(&self) -> Result<Rsync> {
        self.rsync("manifest.xml")
    }
    /// `rsync://.../` (signed objects base)
    pub fn signed_objects(&self) -> Result<Rsync> {
        self.rsync("")
    }
    /// `https://.../rrdp/notification.xml`
    pub fn notify(&self) -> Result<Https> {
        Https::from_string(self.notify_uri.clone())
            .map_err(|e| Error::crypto(format!("bad notify URI: {e}")))
    }
}

/// Join a base URI and a path segment with a single `/`.
pub fn join_uri(base: &str, seg: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), seg.trim_matches('/'))
}

/// Parse DER bytes into an rpki [`Cert`].
pub fn parse_cert(der: &[u8]) -> Result<Cert> {
    Cert::decode(der).map_err(|e| Error::crypto(format!("cannot parse certificate: {e}")))
}

/// Subject name of a parsed cert.
pub fn cert_subject_name(cert: &Cert) -> Name {
    cert.subject().clone()
}

/// Validity window: not_before slightly in the past, not_after `days` ahead.
pub fn validity_days(days: u32) -> Validity {
    Validity::new(
        Time::now() - TimeDelta::try_hours(1).unwrap(),
        Time::now() + TimeDelta::try_days(days as i64).unwrap(),
    )
}

/// Validity window in hours (for EE certs inside signed objects).
pub fn validity_hours(hours: u32) -> Validity {
    Validity::new(
        Time::now() - TimeDelta::try_minutes(5).unwrap(),
        Time::now() + TimeDelta::try_hours(hours as i64).unwrap(),
    )
}

/// Build a self-signed trust-anchor CA certificate.
///
/// `subject_key`/`issuer` are both derived from `pubkey` — standard for a TA.
pub fn build_self_signed_cert<S: Signer>(
    signer: &S,
    key_id: &S::KeyId,
    pubkey: &PublicKey,
    res: &Resources,
    validity: Validity,
    uris: &RepoUris,
) -> Result<Cert> {
    let name = pubkey.to_subject_name();
    let mut cert = TbsCert::new(
        Serial::random(signer).map_err(Error::crypto)?,
        name.clone(),
        validity,
        Some(name),
        pubkey.clone(),
        KeyUsage::Ca,
        Overclaim::Trim,
    );
    cert.set_basic_ca(Some(true));
    apply_sia(&mut cert, uris, &uris.rsync("ca.cer")?, None)?;
    apply_resources(&mut cert, res)?;
    cert.into_cert(signer, key_id)
        .map_err(|e| Error::crypto(format!("self-signed cert signing failed: {e}")))
}

/// Issue a child CA certificate, signed by `issuer_key` of the parent CA.
///
/// `issuer_cert_subject` must be the subject [`Name`] of the parent
/// certificate (so the child's issuer field chains correctly).
#[allow(clippy::too_many_arguments)]
pub fn issue_child_cert<S: Signer>(
    signer: &S,
    issuer_key_id: &S::KeyId,
    issuer_cert_subject: &Name,
    child_pubkey: &PublicKey,
    res: &Resources,
    validity: Validity,
    uris: &RepoUris,
    parent_uris: &RepoUris,
) -> Result<Cert> {
    let mut cert = TbsCert::new(
        Serial::random(signer).map_err(Error::crypto)?,
        issuer_cert_subject.clone(),
        validity,
        Some(child_pubkey.to_subject_name()),
        child_pubkey.clone(),
        KeyUsage::Ca,
        Overclaim::Trim,
    );
    cert.set_basic_ca(Some(true));
    // caIssuer points at the issuer cert in the *parent's* repo.
    apply_sia(&mut cert, uris, &parent_uris.rsync("ca.cer")?, None)?;
    apply_resources(&mut cert, res)?;
    cert.into_cert(signer, issuer_key_id)
        .map_err(|e| Error::crypto(format!("child cert signing failed: {e}")))
}

/// Apply SIA / CRL DP fields shared by self-signed and issued certs.
fn apply_sia(
    cert: &mut TbsCert,
    uris: &RepoUris,
    ca_issuer_uri: &Rsync,
    _notify_override: Option<&Https>,
) -> Result<()> {
    cert.set_ca_repository(Some(uris.rsync("")?));
    cert.set_rpki_manifest(Some(uris.rsync("manifest.xml")?));
    cert.set_signed_object(Some(uris.rsync("")?));
    cert.set_crl_uri(Some(uris.rsync("crl.der")?));
    cert.set_ca_issuer(Some(ca_issuer_uri.clone()));
    cert.set_rpki_notify(Some(uris.notify()?));
    Ok(())
}

/// Apply RFC 3779 resource extensions.
fn apply_resources(cert: &mut TbsCert, res: &Resources) -> Result<()> {
    let v4 = resources::v4_blocks(res)?;
    let v6 = resources::v6_blocks(res)?;
    let asb = resources::as_blocks(res)?;
    if !v4.is_empty() {
        cert.set_v4_resources(IpResources::blocks(v4));
    }
    if !v6.is_empty() {
        cert.set_v6_resources(IpResources::blocks(v6));
    }
    if !asb.is_empty() {
        cert.set_as_resources(AsResources::blocks(asb));
    }
    Ok(())
}

/// Encode a cert to DER bytes.
pub fn cert_to_der(cert: &Cert) -> Vec<u8> {
    cert.to_captured().into_bytes().to_vec()
}

/// Serial number of a cert as hex (for CRL / revocation bookkeeping).
pub fn cert_serial_hex(cert: &Cert) -> String {
    hex::encode(cert.serial_number().into_array())
}

/// Convenience: build [`RepoUris`] for a [`Ca`].
pub fn uris_for_ca(config: &crate::config::Config, ca: &Ca) -> RepoUris {
    RepoUris::for_ca(&config.repo_https_base, &config.repo_rsync_base, &ca.handle)
}
