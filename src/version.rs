//! Build/version reporting: crate version plus embedded git metadata.

/// Full version string, e.g. `0.1.0+g1a2b3c4d5e6` or `0.1.0+g1a2b3c4d5e6-dirty`.
pub fn version() -> String {
    let sha = env!("XRG_GIT_SHA");
    let mut v = format!("{}+g{}", env!("CARGO_PKG_VERSION"), sha);
    if env!("XRG_GIT_DIRTY") == "true" {
        v.push_str("-dirty");
    }
    v
}

/// Short display form for UI footers, e.g. `v0.1.0 (1a2b3c4d5e6)`.
pub fn display() -> String {
    let sha = env!("XRG_GIT_SHA");
    let short: String = sha.chars().take(7).collect();
    format!("v{} ({short})", env!("CARGO_PKG_VERSION"))
}

/// Machine-readable detail for `/api/v1/health` and `xrouteguard version`.
pub fn detail() -> serde_json::Value {
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "full": version(),
        "git_sha": env!("XRG_GIT_SHA"),
        "git_branch": env!("XRG_GIT_BRANCH"),
        "git_dirty": env!("XRG_GIT_DIRTY") == "true",
    })
}
