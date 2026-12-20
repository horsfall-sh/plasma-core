// SPDX-License-Identifier: AGPL-3.0-only

//! `plasma-core-canary`: does a string the bus wrote in plaintext appear in the database file?
//!
//! A sidecar for the store pod, so that "encrypted at rest" is something a deployment can *check*
//! rather than something it inherits from a design note. It reads one file and looks for the exact
//! strings it was configured with — nothing else, from nobody else: the needles come from the
//! environment at startup, so this is not a grep service that answers arbitrary questions about
//! the file. The smoke Job asks once; a NetworkPolicy decides who may ask.
//!
//!     PLASMA_CORE_CANARY_FILE=/data/bus.db \   # its -wal and -shm are scanned too
//!     PLASMA_CORE_CANARY_NEEDLES=PLASMA CORE-CANARY-abc123,smoke-recipient-0 \
//!     PLASMA_CORE_CANARY_LISTEN=0.0.0.0:9191 \
//!     plasma-core-canary
//!
//! `GET /canary` answers `verdict=absent` or `verdict=PRESENT` with a hit count per needle and
//! per file. A missing file is `verdict=unknown`: absence of evidence is not evidence, and a smoke
//! test that passes because it looked at nothing is worse than one that fails.
//!
//! It scans the database **and its write-ahead log**. A WAL is where a page lives until it is
//! checkpointed, so a canary that read only the main file could answer "absent" about 4 KiB while
//! the message sat in plaintext next to it. `PLASMA_CORE_CANARY_FILE` may also be a comma-separated
//! list, and `-wal` / `-shm` siblings are added automatically when they exist.
#![forbid(unsafe_code)]

use plasma_core_store_server::http::{Response, read_request};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::TcpListener;

/// Read the file in chunks, overlapping by enough that a needle cannot hide on a boundary.
fn count_hits(path: &str, needles: &[String]) -> std::io::Result<(u64, Vec<usize>)> {
    const CHUNK: usize = 1 << 20;
    let mut file = std::fs::File::open(path)?;
    let size = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(0))?;
    let overlap = needles.iter().map(|n| n.len()).max().unwrap_or(1).saturating_sub(1);
    let mut hits = vec![0usize; needles.len()];
    let mut buf = vec![0u8; CHUNK + overlap];
    let mut carry = 0usize; // bytes kept from the previous chunk
    loop {
        let read = file.read(&mut buf[carry..])?;
        if read == 0 {
            break;
        }
        let filled = carry + read;
        for (i, needle) in needles.iter().enumerate() {
            hits[i] += count_in(&buf[..filled], needle.as_bytes());
        }
        carry = overlap.min(filled);
        buf.copy_within(filled - carry..filled, 0);
    }
    Ok((size, hits))
}

fn count_in(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack.windows(needle.len()).filter(|w| *w == needle).count()
}

/// Every file to scan: what was asked for, plus the WAL and shared-memory files beside each one.
fn targets(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for base in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(base.to_string());
        for suffix in ["-wal", "-shm"] {
            let sibling = format!("{base}{suffix}");
            if std::path::Path::new(&sibling).exists() {
                out.push(sibling);
            }
        }
    }
    out
}

fn report(spec: &str, needles: &[String]) -> String {
    let mut out = String::new();
    let mut total = 0usize;
    let mut unknown = 0usize;
    let files = targets(spec);
    for path in &files {
        match count_hits(path, needles) {
            Ok((size, hits)) => {
                out.push_str(&format!("file={path} bytes={size}\n"));
                for (needle, n) in needles.iter().zip(&hits) {
                    out.push_str(&format!("  needle={needle} hits={n}\n"));
                }
                total += hits.iter().sum::<usize>();
            }
            Err(e) => {
                out.push_str(&format!("file={path} error={e}\n"));
                unknown += 1;
            }
        }
    }
    out.push_str(&format!("files={}\n", files.len()));
    out.push_str(match (total, unknown) {
        (0, 0) => "verdict=absent\n",
        (0, _) => "verdict=unknown\n",
        _ => "verdict=PRESENT\n",
    });
    out
}

fn main() {
    let path = std::env::var("PLASMA_CORE_CANARY_FILE").unwrap_or_else(|_| {
        eprintln!("PLASMA_CORE_CANARY_FILE must be set");
        std::process::exit(2);
    });
    let needles: Vec<String> = std::env::var("PLASMA_CORE_CANARY_NEEDLES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if needles.is_empty() {
        eprintln!("PLASMA_CORE_CANARY_NEEDLES must list at least one string");
        std::process::exit(2);
    }
    let listen = std::env::var("PLASMA_CORE_CANARY_LISTEN").unwrap_or_else(|_| "0.0.0.0:9191".to_string());
    let listener = match TcpListener::bind(&listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("plasma-core-canary: {listen}: {e}");
            std::process::exit(2);
        }
    };
    // The verdict at startup, so the pod's log carries one even if nobody ever asks.
    eprint!("{}", report(&path, &needles));
    eprintln!("plasma-core-canary listening on {listen}, {} needle(s)", needles.len());

    for incoming in listener.incoming() {
        let Ok(socket) = incoming else { continue };
        let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(10)));
        let Ok(mut out) = socket.try_clone() else { continue };
        let mut reader = BufReader::new(socket);
        let response = match read_request(&mut reader) {
            Ok(req) if req.method == "GET" && (req.path == "/canary" || req.path == "/") => {
                let text = report(&path, &needles);
                eprint!("{text}");
                Response::text(200, &text)
            }
            Ok(_) => Response::text(404, "GET /canary\n"),
            Err(bad) => bad.response(),
        };
        let head = format!(
            "HTTP/1.1 {} OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            response.status,
            response.body.len()
        );
        use std::io::Write as _;
        let _ = out.write_all(head.as_bytes());
        let _ = out.write_all(&response.body);
        let _ = out.flush();
    }
}
