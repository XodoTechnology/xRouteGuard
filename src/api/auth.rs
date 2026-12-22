//! Password hashing (PBKDF2-HMAC-SHA256 via aws-lc-rs) and token generation.

use aws_lc_rs::pbkdf2;
use aws_lc_rs::rand::{self, SecureRandom};
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;

const PBKDF2_ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
const ITERATIONS: u32 = 100_000;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;

/// Valid-format hash used to equalize login timing for unknown usernames.
pub const DUMMY_PASSWORD_HASH: &str =
    "pbkdf2$100000$QyRwdBJiyG9b010g1vHRcw==$qDTcv0AHT/JQeqOSWgbPBbn4+Wqu2Nm0iO5LjY4pQn0=";

/// Hash a password into `pbkdf2$<iter>$<salt_b64>$<hash_b64>`.
pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; SALT_LEN];
    rand::SystemRandom::new()
        .fill(&mut salt)
        .expect("rng failed");
    let mut dk = [0u8; HASH_LEN];
    pbkdf2::derive(
        PBKDF2_ALG,
        NonZeroU32::new(ITERATIONS).unwrap(),
        &salt,
        password.as_bytes(),
        &mut dk,
    );
    use base64::Engine;
    format!(
        "pbkdf2${}${}${}",
        ITERATIONS,
        base64::engine::general_purpose::STANDARD.encode(salt),
        base64::engine::general_purpose::STANDARD.encode(dk),
    )
}

/// Verify a password against a stored hash. Constant-time-ish via pbkdf2::verify.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2" {
        return false;
    }
    let Ok(iterations) = parts[1].parse::<u32>() else {
        return false;
    };
    let Some(iter) = NonZeroU32::new(iterations) else {
        return false;
    };
    use base64::Engine;
    let eng = base64::engine::general_purpose::STANDARD;
    let (Ok(salt), Ok(expected)) = (eng.decode(parts[2]), eng.decode(parts[3])) else {
        return false;
    };
    pbkdf2::verify(PBKDF2_ALG, iter, &salt, password.as_bytes(), &expected).is_ok()
}

/// Generate a random token: `<prefix>_<64 hex chars>`.
pub fn new_token(prefix: &str) -> String {
    let mut buf = [0u8; 32];
    rand::SystemRandom::new()
        .fill(&mut buf)
        .expect("rng failed");
    format!("{prefix}_{}", hex::encode(buf))
}

/// SHA-256 hex of a token (what we store).
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}
