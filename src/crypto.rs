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
use std::sync::{Arc, Mutex};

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

/// The RPKI signer used throughout the application.
///
/// Keys are addressed by their database row id ([`Signer::KeyId`] = `i64`).
/// Parsed `aws_lc_rs` key pairs are cached in memory.
pub struct AppSigner {
    storage: Arc<Storage>,
    key_cache: Mutex<HashMap<i64, Arc<rsa::KeyPair>>>,
    /// Ephemeral keys created via `create_key` (not persisted).
    ephemeral: Mutex<HashMap<i64, Arc<rsa::KeyPair>>>,
    ephemeral_next: Mutex<i64>,
    rng: rand::SystemRandom,
}

impl AppSigner {
    pub fn new(storage: Arc<Storage>) -> Self {
        AppSigner {
            storage,
            key_cache: Mutex::new(HashMap::new()),
            ephemeral: Mutex::new(HashMap::new()),
            ephemeral_next: Mutex::new(-1),
            rng: rand::SystemRandom::new(),
        }
    }

    /// Generate a key, persist it in the `keys` table and return its row id.
    pub fn create_stored_key(&self, kind: &str) -> Result<i64> {
        let k = generate_key()?;
        self.storage.insert_key(kind, &k.private_der, &k.public_der)
    }

    /// Load (and cache) the private key for a DB key id.
    pub fn key_pair(&self, key_id: i64) -> Result<Arc<rsa::KeyPair>> {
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
        let kp = self.key_pair(key_id)?;
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(&signature::RSA_PKCS1_SHA256, &self.rng, data, &mut sig)
            .map_err(|e| Error::crypto(format!("signing failed: {e}")))?;
        Ok(sig)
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

        let kp = if *key < 0 {
            self.ephemeral
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or(SigningError::KeyNotFound)?
        } else {
            self.key_pair(*key)
                .map_err(|e| SigningError::Signer(SignerError(e.to_string())))?
        };

        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(
            &signature::RSA_PKCS1_SHA256,
            &self.rng,
            data.as_ref(),
            &mut sig,
        )
        .map_err(|e| SigningError::Signer(SignerError(e.to_string())))?;
        Ok(Signature::new(algorithm, sig.into()))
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
