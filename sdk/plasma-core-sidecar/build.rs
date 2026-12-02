//! Bakes the source sha into the binary (a139 S15). `PLASMA_CORE_SOURCE_SHA` wins (a reproduced
//! build sets it); else `git rev-parse HEAD`; else "unknown". Never fails the build.
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=PLASMA_CORE_SOURCE_SHA");
    let sha = std::env::var("PLASMA_CORE_SOURCE_SHA").ok().filter(|s| !s.is_empty()).or_else(|| {
        let o = Command::new("git").args(["rev-parse", "HEAD"]).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    });
    let sha = sha.filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=PLASMA_CORE_SOURCE_SHA={sha}");
}
