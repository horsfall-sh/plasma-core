//! Bakes the source sha into the binary (a139 S15). `PLASMA_CORE_SOURCE_SHA` wins (a reproduced
//! build sets it); else `git rev-parse HEAD`; else "unknown". Never fails the build.
//! On the git path it also reruns when HEAD or the ref it names moves, so an incremental build
//! does not keep a stale sha.
use std::path::Path;
use std::process::Command;

/// The text of a successful git command, trimmed; None when git is absent or the command fails
/// (no `.git`, a source tarball).
fn git(args: &[&str]) -> Option<String> {
    let o = Command::new("git").args(args).output().ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Watch `.git/HEAD`, the ref it names and `packed-refs`. A path that does not exist is left out:
/// cargo treats a missing watched file as always changed and would rebuild every time.
fn watch_git_head() {
    let mut paths = vec![
        git(&["rev-parse", "--git-path", "HEAD"]),
        git(&["rev-parse", "--git-path", "packed-refs"]),
    ];
    if let Some(name) = git(&["symbolic-ref", "-q", "HEAD"]) {
        paths.push(git(&["rev-parse", "--git-path", &name]));
    }
    for path in paths.into_iter().flatten().filter(|p| Path::new(p).exists()) {
        println!("cargo:rerun-if-changed={path}");
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=PLASMA_CORE_SOURCE_SHA");
    let sha = std::env::var("PLASMA_CORE_SOURCE_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            watch_git_head();
            git(&["rev-parse", "HEAD"])
        });
    let sha = sha
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=PLASMA_CORE_SOURCE_SHA={sha}");
}
