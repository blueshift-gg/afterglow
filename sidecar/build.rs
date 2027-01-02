//! Records the commit the sidecar is built from, for `version` and the log.

use std::path::Path;
use std::process::Command;

/// What ends up in the binaries: a change here is a new build, and an
/// uncommitted one makes it "modified".
const SOURCES: [&str; 6] = [
    "agave",
    "firedancer",
    "sidecar",
    "crates",
    "Cargo.toml",
    "Cargo.lock",
];

fn main() {
    println!("cargo:rerun-if-env-changed=AFTERGLOW_COMMIT");
    for s in SOURCES {
        println!("cargo:rerun-if-changed=../{s}");
    }
    // Written by every commit, checkout and pull.
    for f in ["HEAD", "logs/HEAD"] {
        if let Some(p) = git(&["rev-parse", "--git-path", f]) {
            let p = Path::new("..").join(p);
            if p.exists() {
                println!("cargo:rerun-if-changed={}", p.display());
            }
        }
    }
    // Set by whoever builds without a checkout (a source archive, Docker).
    let commit = std::env::var("AFTERGLOW_COMMIT")
        .ok()
        .filter(|c| !c.is_empty())
        .or_else(commit)
        .unwrap_or_else(|| "unknown commit".into());
    println!(
        "cargo:rustc-env=AFTERGLOW_VERSION={} ({commit})",
        std::env::var("CARGO_PKG_VERSION").unwrap()
    );
}

/// `<hash> <date>`, and whether the sources differ from it.
fn commit() -> Option<String> {
    // An archive unpacked inside another repository is not that repository.
    let top = Path::new(&git(&["rev-parse", "--show-toplevel"])?)
        .canonicalize()
        .ok()?;
    if top != Path::new("..").canonicalize().ok()? {
        return None;
    }
    let mut c = git(&["log", "-1", "--abbrev=10", "--format=%h %cs"])?;
    let mut status = vec!["status", "--porcelain", "--"];
    status.extend(SOURCES);
    if !git(&status)?.is_empty() {
        c += ", modified";
    }
    Some(c)
}

/// Runs git in the workspace root; its output if it succeeded.
fn git(args: &[&str]) -> Option<String> {
    let o = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir("..")
        .output()
        .ok()?;
    let out = String::from_utf8(o.stdout).ok()?;
    o.status.success().then(|| out.trim().to_string())
}
