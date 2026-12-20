// SPDX-License-Identifier: AGPL-3.0-only

//! The signer's own append-only copy of the ledger, and what it last signed. The mirror is the
//! auditor's evidence: every entry in it was verified against the pinned ledger key and the
//! hash chain before it was written. Files in the state directory:
//!
//! - `mirror.bin`: repeated `u32 BE length ‖ signed entry bytes`
//! - `signed.txt`: `<size> <root hex>` of the last checkpoint this signer signed
//! - `checkpoint.note`: that note, as submitted

use crate::Error;
use plasma_core_crypto::hash::merkle_root;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub struct Mirror {
    dir: PathBuf,
    entries: Vec<Vec<u8>>,
    signed: Option<(u64, [u8; 32])>,
}

impl Mirror {
    pub fn open(dir: &Path) -> Result<Mirror, Error> {
        fs::create_dir_all(dir)?;
        let mut entries = Vec::new();
        let p = dir.join("mirror.bin");
        if p.exists() {
            let mut buf = Vec::new();
            File::open(&p)?.read_to_end(&mut buf)?;
            let mut at = 0;
            while at < buf.len() {
                if at + 4 > buf.len() {
                    return Err(Error::Mirror("mirror.bin: truncated length".into()));
                }
                let n = u32::from_be_bytes(buf[at..at + 4].try_into().expect("4")) as usize;
                at += 4;
                if at + n > buf.len() {
                    return Err(Error::Mirror("mirror.bin: truncated entry".into()));
                }
                entries.push(buf[at..at + n].to_vec());
                at += n;
            }
        }
        let signed = match fs::read_to_string(dir.join("signed.txt")) {
            Ok(s) => {
                let mut it = s.split_whitespace();
                let size: Option<u64> = it.next().and_then(|x| x.parse().ok());
                let root: Option<[u8; 32]> = it
                    .next()
                    .and_then(|x| hex::decode(x).ok())
                    .and_then(|v| v.try_into().ok());
                match (size, root) {
                    (Some(s), Some(r)) => Some((s, r)),
                    _ => return Err(Error::Mirror("signed.txt: unreadable".into())),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if let Some((s, _)) = signed
            && s > entries.len() as u64
        {
            return Err(Error::Mirror("signed.txt: size beyond the mirror".into()));
        }
        Ok(Mirror {
            dir: dir.to_path_buf(),
            entries,
            signed,
        })
    }

    pub fn len(&self) -> u64 {
        self.entries.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }
    pub fn last(&self) -> Option<&[u8]> {
        self.entries.last().map(|e| e.as_slice())
    }
    /// `(size, root)` of the last checkpoint this signer signed.
    pub fn signed(&self) -> Option<(u64, [u8; 32])> {
        self.signed
    }

    /// Append one verified entry: to the file first (synced), then to memory.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("mirror.bin"))?;
        f.write_all(&(bytes.len() as u32).to_be_bytes())?;
        f.write_all(bytes)?;
        f.sync_data()?;
        self.entries.push(bytes.to_vec());
        Ok(())
    }

    /// The RFC 6962 root over the first `n` entries.
    pub fn root(&self, n: u64) -> [u8; 32] {
        let leaves: Vec<&[u8]> = self.entries[..n as usize].iter().map(|e| e.as_slice()).collect();
        merkle_root(&leaves)
    }

    pub fn record_signed(&mut self, size: u64, root: [u8; 32], note: &str) -> Result<(), Error> {
        write_atomic(&self.dir.join("checkpoint.note"), note.as_bytes())?;
        write_atomic(
            &self.dir.join("signed.txt"),
            format!("{size} {}\n", hex::encode(root)).as_bytes(),
        )?;
        self.signed = Some((size, root));
        Ok(())
    }
}

fn write_atomic(p: &Path, data: &[u8]) -> Result<(), Error> {
    let tmp = p.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, p)?;
    Ok(())
}
