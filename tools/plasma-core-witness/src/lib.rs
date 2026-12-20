// SPDX-License-Identifier: AGPL-3.0-only

//! plasma-core-witness: the reference witness (protocol §10.4). It holds a witness key, knows a fixed
//! set of origins with their checkpoint keys, and cosigns a checkpoint only when the signer's
//! consistency proof shows the new tree extends the last one this witness recorded. Its state
//! is written before the cosignature leaves, so it never vouches for a history it has not
//! recorded. Every cosigned note is kept, and committed to git when asked, so the witnessed
//! history is itself an append-only, independently hosted record.
#![forbid(unsafe_code)]

use core::fmt;
use ed25519_dalek::SigningKey;
use plasma_core_crypto::merkle::verify_consistency;
use plasma_core_proto::checkpoint::{self, Checkpoint, Known, WitnessRequest};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Proto(plasma_core_proto::Error),
    State(String),
    Git(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Proto(e) => write!(f, "protocol: {e}"),
            Error::State(m) => write!(f, "state: {m}"),
            Error::Git(m) => write!(f, "git: {m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<plasma_core_proto::Error> for Error {
    fn from(e: plasma_core_proto::Error) -> Self {
        Error::Proto(e)
    }
}

/// An origin this witness serves and the checkpoint key it pins for it.
#[derive(Debug, Clone)]
pub struct Origin {
    pub origin: String,
    pub checkpoint_key: Known,
}

/// What the witness answered (§10.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The note with this witness's cosignature/v1 line appended.
    Cosigned(String),
    /// `old` did not match the size this witness last cosigned; here is that size.
    Conflict(u64),
    /// A smaller size, or the same size with another root: the stored root at that size.
    Fork([u8; 32]),
    /// Anything else that fails (unknown origin, bad signature, bad proof, unreadable request).
    Refused(String),
}

pub struct Witness {
    pub name: String,
    pub sk: SigningKey,
    pub dir: PathBuf,
    pub origins: Vec<Origin>,
    /// Commit every cosigned note to a git repository at `dir`.
    pub git: bool,
}

impl Witness {
    pub fn known(&self) -> Known {
        Known {
            name: self.name.clone(),
            pubkey: self.sk.verifying_key().to_bytes(),
            sig_type: checkpoint::SIG_TYPE_COSIGNATURE_V1,
        }
    }

    fn slug(origin: &str) -> String {
        origin
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    fn state_path(&self, origin: &str) -> PathBuf {
        self.dir.join("state").join(format!("{}.txt", Self::slug(origin)))
    }

    /// `(size, root)` this witness last cosigned for `origin`.
    pub fn state(&self, origin: &str) -> Result<Option<(u64, [u8; 32])>, Error> {
        match fs::read_to_string(self.state_path(origin)) {
            Ok(s) => {
                let mut it = s.split_whitespace();
                let size: Option<u64> = it.next().and_then(|x| x.parse().ok());
                let root: Option<[u8; 32]> = it
                    .next()
                    .and_then(|x| hex::decode(x).ok())
                    .and_then(|v| v.try_into().ok());
                match (size, root) {
                    (Some(s), Some(r)) => Ok(Some((s, r))),
                    _ => Err(Error::State(format!("{origin}: unreadable state"))),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Handle one signer message; `ts` is the cosignature timestamp (unix seconds).
    pub fn process(&mut self, text: &str, ts: u64) -> Result<Verdict, Error> {
        let req = match WitnessRequest::parse(text) {
            Ok(r) => r,
            Err(e) => return Ok(Verdict::Refused(format!("request: {e}"))),
        };
        let cp = match checkpoint::split(&req.note).and_then(|(t, _)| Checkpoint::parse(t)) {
            Ok(cp) => cp,
            Err(e) => return Ok(Verdict::Refused(format!("note: {e}"))),
        };
        let Some(o) = self.origins.iter().find(|o| o.origin == cp.origin) else {
            return Ok(Verdict::Refused(format!("unknown origin {}", cp.origin)));
        };
        match checkpoint::verify(&req.note, std::slice::from_ref(&o.checkpoint_key)) {
            Ok((_, v)) if v.signers.contains(&o.checkpoint_key.name) => {}
            _ => return Ok(Verdict::Refused("checkpoint signature".into())),
        }
        match self.state(&cp.origin)? {
            None => {
                // first sight of this origin: nothing to be consistent with
                if req.old != 0 {
                    return Ok(Verdict::Conflict(0));
                }
            }
            Some((size, root)) => {
                if cp.size < size || (cp.size == size && cp.root != root) {
                    return Ok(Verdict::Fork(root));
                }
                if req.old != size {
                    return Ok(Verdict::Conflict(size));
                }
                if !verify_consistency(size, cp.size, &root, &cp.root, &req.proof) {
                    return Ok(Verdict::Refused("consistency proof".into()));
                }
            }
        }
        let cosigned = checkpoint::cosign(&req.note, &self.name, &self.sk, ts)?;
        self.record(&cp, &cosigned)?;
        Ok(Verdict::Cosigned(cosigned))
    }

    /// Durable first: the state file, then the note, then (optionally) the git commit.
    fn record(&self, cp: &Checkpoint, cosigned: &str) -> Result<(), Error> {
        let sp = self.state_path(&cp.origin);
        fs::create_dir_all(sp.parent().expect("state dir"))?;
        write_atomic(&sp, format!("{} {}\n", cp.size, hex::encode(cp.root)).as_bytes())?;
        let notes = self.dir.join("notes").join(Self::slug(&cp.origin));
        fs::create_dir_all(&notes)?;
        write_atomic(&notes.join(format!("{:020}.note", cp.size)), cosigned.as_bytes())?;
        if self.git {
            self.git_commit(&format!("witness {}: size {}", cp.origin, cp.size))?;
        }
        Ok(())
    }

    fn git_commit(&self, msg: &str) -> Result<(), Error> {
        if !self.dir.join(".git").exists() {
            git(&self.dir, &["init", "-q"])?;
        }
        git(&self.dir, &["add", "-A"])?;
        git(
            &self.dir,
            &[
                "-c",
                "user.name=plasma-core-witness",
                "-c",
                "user.email=witness@localhost",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                msg,
            ],
        )
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<(), Error> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| Error::Git(e.to_string()))?;
    if !out.status.success() {
        return Err(Error::Git(format!(
            "git {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn write_atomic(p: &Path, data: &[u8]) -> Result<(), Error> {
    let tmp = p.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, p)?;
    Ok(())
}
