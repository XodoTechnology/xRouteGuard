//! Cryptographic key management and the RPKI [`Signer`] implementation.
//!
//! Private keys are generated with aws-lc-rs (RSA-2048, the only algorithm
//! permitted for RPKI resource certificates) and stored in the database as
//! PKCS#8 DER. The [`AppSigner`] implements [`rpki::crypto::Signer`] so it
//! can be passed to all rpki-rs object builders.

use crate::error::{Error, Result};
use crate::storage::{KeyRow, Storage};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::encoding::PublicKeyX509Der;
use aws_lc_rs::rand::{self, SecureRandom};
use aws_lc_rs::rsa;
use aws_lc_rs::signature::{self, KeyPair as _};
use rpki::crypto::keys::{PublicKey, PublicKeyFormat};
use rpki::crypto::signature::{Signature, SignatureAlgorithm};
use rpki::crypto::signer::{KeyError, Signer, SigningError};
use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Error type for signing operations.
#[derive(Debug)]
pub struct SignerError(pub String);

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for SignerError {}

impl From<String> for SignerError {
    fn from(s: String) -> Self {
        SignerError(s)
    }
}
impl From<&str> for SignerError {
    fn from(s: &str) -> Self {
        SignerError(s.to_string())
    }
}

/// A generated or loaded RSA key pair.
pub struct GeneratedKey {
    /// PKCS#8 DER private key.
    pub private_der: Vec<u8>,
    /// X.509 SubjectPublicKeyInfo DER public key.
    pub public_der: Vec<u8>,
}

/// Generate a new RSA-2048 key pair.
pub fn generate_key() -> Result<GeneratedKey> {
    let kp = rsa::KeyPair::generate(rsa::KeySize::Rsa2048)
        .map_err(|e| Error::crypto(format!("key generation failed: {e}")))?;
    let private_der = kp
        .as_der()
        .map_err(|_| Error::crypto("private key encode failed"))?
        .as_ref()
        .to_vec();
    let public_der = AsDer::<PublicKeyX509Der>::as_der(kp.public_key())
        .map_err(|_| Error::crypto("public key encode failed"))?
        .as_ref()
        .to_vec();
    Ok(GeneratedKey {
        private_der,
        public_der,
    })
}

/// Parse a stored private key (PKCS#8 DER).
pub fn parse_private_key(der: &[u8]) -> Result<rsa::KeyPair> {
    rsa::KeyPair::from_pkcs8(der).map_err(|e| Error::crypto(format!("invalid private key: {e}")))
}

/// Parse a stored public key (SPKI DER) into an rpki [`PublicKey`].
pub fn parse_public_key(der: &[u8]) -> Result<PublicKey> {
    PublicKey::decode(der).map_err(|e| Error::crypto(format!("invalid public key: {e}")))
}

/// Private-key storage/signing backend.
#[derive(Clone, Debug)]
pub enum KeyBackend {
    /// RSA keys generated locally and stored in the database (default).
    Db,
    /// Signing delegated to an external helper program (HSM, PKCS#11,
    /// cloud KMS CLI, ...). The helper protocol is:
    ///
    /// * `<cmd> keygen <key_ref>` → writes the SPKI DER public key to stdout
    /// * `<cmd> sign <key_ref>`  → reads data on stdin, writes the raw
    ///   RSA-PKCS1v1.5/SHA-256 signature to stdout
    /// * `<cmd> delete <key_ref>` → best-effort key removal
    ///
    /// `key_ref` is an opaque label chosen by xRouteGuard and stored in the
    /// `keys.private_der` column in place of key material.
    Command { program: String },
}

/// The RPKI signer used throughout the application.
///
/// Keys are addressed by their database row id ([`Signer::KeyId`] = `i64`).
/// Parsed `aws_lc_rs` key pairs are cached in memory. With the `command`
/// backend, stored keys are signed by the configured helper instead.
pub struct AppSigner {
    storage: Arc<Storage>,
    backend: KeyBackend,
    key_cache: Mutex<HashMap<i64, Arc<rsa::KeyPair>>>,
    /// Ephemeral keys created via `create_key` (not persisted).
    ephemeral: Mutex<HashMap<i64, Arc<rsa::KeyPair>>>,
    ephemeral_next: Mutex<i64>,
    rng: rand::SystemRandom,
}

/// Timeout for external signer invocations.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

impl AppSigner {
    pub fn new(storage: Arc<Storage>, backend: KeyBackend) -> Self {
        AppSigner {
            storage,
            backend,
            key_cache: Mutex::new(HashMap::new()),
            ephemeral: Mutex::new(HashMap::new()),
            ephemeral_next: Mutex::new(-1),
            rng: rand::SystemRandom::new(),
        }
    }

    /// Generate a key, persist it in the `keys` table and return its row id.
    pub fn create_stored_key(&self, kind: &str) -> Result<i64> {
        match &self.backend {
            KeyBackend::Db => {
                let k = generate_key()?;
                self.storage.insert_key(kind, &k.private_der, &k.public_der)
            }
            KeyBackend::Command { program } => {
                let key_ref = format!("xrg-{}-{}", kind, uuid::Uuid::new_v4().simple());
                let public_der = run_command(program, "keygen", &key_ref, &[])?;
                // Store the opaque reference where the private key would go.
                self.storage
                    .insert_key(kind, key_ref.as_bytes(), &public_der)
            }
        }
    }

    /// Load (and cache) the private key for a DB key id.
    /// Only valid for the `db` backend.
    pub fn key_pair(&self, key_id: i64) -> Result<Arc<rsa::KeyPair>> {
        if !matches!(self.backend, KeyBackend::Db) {
            return Err(Error::crypto("key_pair() requires the db signer backend"));
        }
        if let Some(kp) = self.key_cache.lock().unwrap().get(&key_id) {
            return Ok(kp.clone());
        }
        let row: KeyRow = self
            .storage
            .get_key(key_id)?
            .ok_or_else(|| Error::crypto(format!("key {key_id} not found")))?;
        let kp = Arc::new(parse_private_key(&row.private_der)?);
        self.key_cache.lock().unwrap().insert(key_id, kp.clone());
        Ok(kp)
    }

    /// Public key info for a DB key id.
    pub fn public_key(&self, key_id: i64) -> Result<PublicKey> {
        let row = self
            .storage
            .get_key(key_id)?
            .ok_or_else(|| Error::crypto(format!("key {key_id} not found")))?;
        parse_public_key(&row.public_der)
    }

    /// Sign arbitrary data with a stored key (RSA PKCS#1 v1.5 + SHA-256).
    pub fn sign_rsa(&self, key_id: i64, data: &[u8]) -> Result<Vec<u8>> {
        match &self.backend {
            KeyBackend::Db => {
                let kp = self.key_pair(key_id)?;
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &self.rng, data, &mut sig)
                    .map_err(|e| Error::crypto(format!("signing failed: {e}")))?;
                Ok(sig)
            }
            KeyBackend::Command { program } => {
                let key_ref = self.key_ref(key_id)?;
                run_command(program, "sign", &key_ref, data)
            }
        }
    }

    /// The opaque key reference stored for a command-backend key.
    fn key_ref(&self, key_id: i64) -> Result<String> {
        let row = self
            .storage
            .get_key(key_id)?
            .ok_or_else(|| Error::crypto(format!("key {key_id} not found")))?;
        String::from_utf8(row.private_der)
            .map_err(|_| Error::crypto(format!("key {key_id} has no command reference")))
    }
}

impl Signer for AppSigner {
    type KeyId = i64;
    type Error = SignerError;

    fn create_key(
        &self,
        algorithm: PublicKeyFormat,
    ) -> std::result::Result<Self::KeyId, Self::Error> {
        if algorithm != PublicKeyFormat::Rsa {
            return Err(SignerError("only RSA keys are supported".into()));
        }
        let kp = rsa::KeyPair::generate(rsa::KeySize::Rsa2048)
            .map_err(|e| SignerError(format!("keygen failed: {e}")))?;
        let mut next = self.ephemeral_next.lock().unwrap();
        *next -= 1;
        let id = *next;
        self.ephemeral.lock().unwrap().insert(id, Arc::new(kp));
        Ok(id)
    }

    fn get_key_info(
        &self,
        key: &Self::KeyId,
    ) -> std::result::Result<PublicKey, KeyError<Self::Error>> {
        // Ephemeral keys live only in memory.
        if *key < 0 {
            let eph = self.ephemeral.lock().unwrap();
            let kp = eph.get(key).ok_or(KeyError::KeyNotFound)?;
            let der = AsDer::<PublicKeyX509Der>::as_der(kp.public_key())
                .map_err(|e| KeyError::Signer(SignerError(format!("{e:?}"))))?;
            return PublicKey::decode(der.as_ref())
                .map_err(|e| KeyError::Signer(SignerError(e.to_string())));
        }
        let row = self
            .storage
            .get_key(*key)
            .map_err(|e| KeyError::Signer(SignerError(e.to_string())))?
            .ok_or(KeyError::KeyNotFound)?;
        PublicKey::decode(row.public_der.as_slice())
            .map_err(|e| KeyError::Signer(SignerError(e.to_string())))
    }

    fn destroy_key(&self, key: &Self::KeyId) -> std::result::Result<(), KeyError<Self::Error>> {
        if *key < 0 {
            self.ephemeral.lock().unwrap().remove(key);
        }
        Ok(())
    }

    fn sign<Alg: SignatureAlgorithm, D: AsRef<[u8]> + ?Sized>(
        &self,
        key: &Self::KeyId,
        algorithm: Alg,
        data: &D,
    ) -> std::result::Result<Signature<Alg>, SigningError<Self::Error>> {
        if !matches!(
            algorithm.signing_algorithm(),
            rpki::crypto::signer::SigningAlgorithm::RsaSha256
        ) {
            return Err(SigningError::IncompatibleKey);
        }

        let sig_bytes = if *key < 0 {
            let kp = self
                .ephemeral
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or(SigningError::KeyNotFound)?;
            let mut sig = vec![0u8; kp.public_modulus_len()];
            kp.sign(
                &signature::RSA_PKCS1_SHA256,
                &self.rng,
                data.as_ref(),
                &mut sig,
            )
            .map_err(|e| SigningError::Signer(SignerError(e.to_string())))?;
            sig
        } else {
            self.sign_rsa(*key, data.as_ref())
                .map_err(|e| SigningError::Signer(SignerError(e.to_string())))?
        };
        Ok(Signature::new(algorithm, sig_bytes.into()))
    }

    fn sign_one_off<Alg: SignatureAlgorithm, D: AsRef<[u8]> + ?Sized>(
        &self,
        algorithm: Alg,
        data: &D,
    ) -> std::result::Result<(Signature<Alg>, PublicKey), Self::Error> {
        if !matches!(
            algorithm.signing_algorithm(),
            rpki::crypto::signer::SigningAlgorithm::RsaSha256
        ) {
            return Err(SignerError("only RSA signatures are supported".into()));
        }
        let kp = rsa::KeyPair::generate(rsa::KeySize::Rsa2048)
            .map_err(|e| SignerError(format!("keygen failed: {e}")))?;
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(
            &signature::RSA_PKCS1_SHA256,
            &self.rng,
            data.as_ref(),
            &mut sig,
        )
        .map_err(|e| SignerError(format!("sign failed: {e}")))?;
        let der = AsDer::<PublicKeyX509Der>::as_der(kp.public_key())
            .map_err(|e| SignerError(format!("{e:?}")))?;
        let pubkey = PublicKey::decode(der.as_ref()).map_err(|e| SignerError(e.to_string()))?;
        Ok((Signature::new(algorithm, sig.into()), pubkey))
    }

    fn rand(&self, target: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.rng
            .fill(target)
            .map_err(|e| SignerError(format!("rng failed: {e}")))
    }
}

// ================= external command backend =================

/// Run the signer helper: `<program> <op> <key_ref>`, optional stdin data,
/// stdout captured as raw bytes. Enforces a timeout by spawning a watchdog.
fn run_command(program: &str, op: &str, key_ref: &str, stdin_data: &[u8]) -> Result<Vec<u8>> {
    if program.is_empty() {
        return Err(Error::crypto(
            "signer backend is 'command' but signer.command is not set",
        ));
    }
    let mut child = Command::new(program)
        .arg(op)
        .arg(key_ref)
        .stdin(if stdin_data.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::crypto(format!("signer command spawn failed: {e}")))?;

    // Write stdin on a separate thread: a payload larger than the OS pipe
    // buffer would otherwise block `write_all` forever while the child is
    // still starting up, and the timeout below would never get to run.
    let stdin_handle = child.stdin.take();
    let writer = if stdin_data.is_empty() {
        None
    } else {
        let data = stdin_data.to_vec();
        Some(std::thread::spawn(move || {
            if let Some(mut stdin) = stdin_handle {
                let _ = stdin.write_all(&data);
                // Dropping stdin here signals EOF to the child.
            }
        }))
    };

    // Wait with timeout: poll try_wait in a loop.
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() > COMMAND_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::crypto(format!(
                        "signer command timed out after {:?}",
                        COMMAND_TIMEOUT
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(Error::crypto(format!("signer command wait failed: {e}")));
            }
        }
    };

    // Reap the writer thread (it exits once the child closes stdin or
    // finishes reading); don't let a stuck writer wedge the timeout path.
    if let Some(w) = writer {
        let _ = w.join();
    }

    let mut stdout = Vec::new();
    let mut stderr = String::new();
    if let Some(mut o) = child.stdout.take() {
        use std::io::Read;
        let _ = o.read_to_end(&mut stdout);
    }
    if let Some(mut e) = child.stderr.take() {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = e.read_to_end(&mut buf);
        stderr = String::from_utf8_lossy(&buf).trim().to_string();
    }
    if !status.success() {
        return Err(Error::crypto(format!(
            "signer command '{op}' failed ({}): {stderr}",
            status
        )));
    }
    if stdout.is_empty() {
        return Err(Error::crypto(format!(
            "signer command '{op}' produced no output"
        )));
    }
    Ok(stdout)
}
