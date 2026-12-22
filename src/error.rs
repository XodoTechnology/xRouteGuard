use std::fmt;

/// Top-level error type for xRouteGuard.
#[derive(Debug)]
pub enum Error {
    /// Configuration problem.
    Config(String),
    /// Storage / database failure.
    Storage(rusqlite::Error),
    /// I/O failure.
    Io(std::io::Error),
    /// Cryptographic / RPKI object failure.
    Crypto(String),
    /// Bad user input.
    BadRequest(String),
    /// Resource not found.
    NotFound(String),
    /// Operation not allowed in current state.
    Conflict(String),
    /// Authentication / authorization failure.
    Unauthorized(String),
    /// Serialization failure.
    Serde(serde_json::Error),
    /// HTTP client failure (parent exchanges, webhooks, RIS).
    Http(reqwest::Error),
    /// TOML parse failure.
    Toml(toml::de::Error),
    /// RFC 6492 provisioning status code (parent-side error responses).
    Provisioning(u64),
    /// Catch-all.
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(m) => write!(f, "config error: {m}"),
            Error::Storage(e) => write!(f, "storage error: {e}"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
            Error::BadRequest(m) => write!(f, "bad request: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::Conflict(m) => write!(f, "conflict: {m}"),
            Error::Unauthorized(m) => write!(f, "unauthorized: {m}"),
            Error::Serde(e) => write!(f, "serde error: {e}"),
            Error::Http(e) => write!(f, "http error: {e}"),
            Error::Toml(e) => write!(f, "toml error: {e}"),
            Error::Provisioning(c) => write!(f, "provisioning error {c}"),
            Error::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e)
    }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Serde(e)
    }
}
impl From<toml::de::Error> for Error {
    fn from(e: toml::de::Error) -> Self {
        Error::Toml(e)
    }
}
impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Http(e)
    }
}

impl Error {
    pub fn crypto<E: fmt::Display>(e: E) -> Self {
        Error::Crypto(e.to_string())
    }
    pub fn other<E: fmt::Display>(e: E) -> Self {
        Error::Other(e.to_string())
    }
}
