//! Embed VCS/build metadata into the binary so `--version`, the UI,
//! health endpoint and metrics can report exactly what is running.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn main() {
    // Rebuild when HEAD or the working tree changes.
    println!("cargo:rerun-if-changed=.git/HEAD");
    if let Some(gitdir) = git(&["rev-parse", "--git-dir"]) {
        println!("cargo:rerun-if-changed={gitdir}/HEAD");
    }

    let sha = git(&["rev-parse", "--short=12", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let dirty = git(&["status", "--porcelain"])
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let branch = git(&["rev-parse", "--abbrev-ref", "HEAD"]).unwrap_or_else(|| "unknown".into());

    println!("cargo:rustc-env=XRG_GIT_SHA={sha}");
    println!("cargo:rustc-env=XRG_GIT_BRANCH={branch}");
    println!("cargo:rustc-env=XRG_GIT_DIRTY={dirty}");
}
