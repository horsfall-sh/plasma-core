// SPDX-License-Identifier: AGPL-3.0-only

//! The witness against a growing tree (protocol §10.4): first sight, consistent growth,
//! conflicts, bad proofs, forks, idempotent re-signing, unknown origins and keys, durable state,
//! and the git record.

use ed25519_dalek::SigningKey;
use plasma_core_crypto::hash::merkle_root;
use plasma_core_crypto::merkle::consistency_proof;
use plasma_core_proto::checkpoint::{self, Checkpoint, Known, WitnessRequest};
use plasma_core_witness::{Origin, Verdict, Witness};
use std::path::PathBuf;

const ORIGIN: &str = "plasma-core/testbus/ledger";

fn leaves(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("entry-{i}").into_bytes()).collect()
}

fn note(ck: &SigningKey, size: usize, root: [u8; 32]) -> String {
    let cp = Checkpoint {
        origin: ORIGIN.into(),
        size: size as u64,
        root,
        extensions: vec![],
    };
    checkpoint::sign(&cp.text(), "ck", ck).unwrap()
}

fn request(all: &[Vec<u8>], old: usize, size: usize, note: &str) -> String {
    let refs: Vec<&[u8]> = all[..size].iter().map(|l| l.as_slice()).collect();
    // no proof can exist for old > size: that message is a fork, and the witness says so
    let proof = if old == 0 || old > size {
        vec![]
    } else {
        consistency_proof(&refs, old).unwrap()
    };
    WitnessRequest {
        old: old as u64,
        proof,
        note: note.to_string(),
    }
    .encode()
}

fn root_of(all: &[Vec<u8>], size: usize) -> [u8; 32] {
    let refs: Vec<&[u8]> = all[..size].iter().map(|l| l.as_slice()).collect();
    merkle_root(&refs)
}

fn witness(tag: &str, ck: &SigningKey, git: bool) -> Witness {
    let dir: PathBuf = std::env::temp_dir().join(format!("plasma-core-witness-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    Witness {
        name: "w1".into(),
        sk: SigningKey::from_bytes(&[0xc2; 32]),
        dir,
        origins: vec![Origin {
            origin: ORIGIN.into(),
            checkpoint_key: Known {
                name: "ck".into(),
                pubkey: ck.verifying_key().to_bytes(),
                sig_type: checkpoint::SIG_TYPE_ED25519,
            },
        }],
        git,
    }
}

#[test]
fn consistent_growth_is_cosigned_and_everything_else_is_not() {
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let all = leaves(8);
    let mut w = witness("growth", &ck, false);
    // first sight: no proof needed, old must be 0
    let n3 = note(&ck, 3, root_of(&all, 3));
    assert_eq!(
        w.process(&request(&all, 1, 3, &n3), 1000).unwrap(),
        Verdict::Conflict(0)
    );
    let Verdict::Cosigned(c3) = w.process(&request(&all, 0, 3, &n3), 1000).unwrap() else {
        panic!()
    };
    let (cp, v) = checkpoint::verify(&c3, &[w.known()]).unwrap();
    assert_eq!((cp.size, v.witnesses), (3, vec![("w1".to_string(), 1000)]));
    assert_eq!(w.state(ORIGIN).unwrap(), Some((3, root_of(&all, 3))));
    // growth with the right proof
    let n5 = note(&ck, 5, root_of(&all, 5));
    assert!(matches!(
        w.process(&request(&all, 3, 5, &n5), 1001).unwrap(),
        Verdict::Cosigned(_)
    ));
    // wrong `old`: the witness says what it has, and signs nothing
    let n7 = note(&ck, 7, root_of(&all, 7));
    assert_eq!(
        w.process(&request(&all, 3, 7, &n7), 1002).unwrap(),
        Verdict::Conflict(5)
    );
    assert_eq!(w.state(ORIGIN).unwrap().unwrap().0, 5);
    // a proof for another history: refused
    let mut bad = WitnessRequest::parse(&request(&all, 5, 7, &n7)).unwrap();
    if let Some(h) = bad.proof.first_mut() {
        h[0] ^= 1;
    } else {
        bad.proof.push([1; 32]);
    }
    assert_eq!(
        w.process(&bad.encode(), 1003).unwrap(),
        Verdict::Refused("consistency proof".into())
    );
    // a checkpoint over a different history at a larger size: the proof cannot exist, refused
    let mut other = leaves(7);
    other[1] = b"rewritten".to_vec();
    let n7_other = note(&ck, 7, root_of(&other, 7));
    let refs: Vec<&[u8]> = other.iter().map(|l| l.as_slice()).collect();
    let fake = WitnessRequest {
        old: 5,
        proof: consistency_proof(&refs, 5).unwrap(),
        note: n7_other,
    };
    assert_eq!(
        w.process(&fake.encode(), 1004).unwrap(),
        Verdict::Refused("consistency proof".into())
    );
    // the real size 7 goes through
    assert!(matches!(
        w.process(&request(&all, 5, 7, &n7), 1005).unwrap(),
        Verdict::Cosigned(_)
    ));
    // forks: smaller size, or the same size with another root
    assert_eq!(
        w.process(&request(&all, 7, 5, &n5), 1006).unwrap(),
        Verdict::Fork(root_of(&all, 7))
    );
    let n7_fork = note(&ck, 7, [9; 32]);
    assert_eq!(
        w.process(&request(&all, 7, 7, &n7_fork), 1007).unwrap(),
        Verdict::Fork(root_of(&all, 7))
    );
    // the same checkpoint again: idempotent
    assert!(matches!(
        w.process(&request(&all, 7, 7, &n7), 1008).unwrap(),
        Verdict::Cosigned(_)
    ));
    // unknown origin, unknown checkpoint key, garbage
    let foreign = checkpoint::sign(
        &Checkpoint {
            origin: "plasma-core/other/ledger".into(),
            size: 1,
            root: [0; 32],
            extensions: vec![],
        }
        .text(),
        "ck",
        &ck,
    )
    .unwrap();
    assert!(
        matches!(w.process(&request(&all, 0, 1, &foreign), 1009).unwrap(), Verdict::Refused(m) if m.contains("unknown origin"))
    );
    let other_key = SigningKey::from_bytes(&[0xd1; 32]);
    let n8_badkey = note(&other_key, 8, root_of(&all, 8));
    assert_eq!(
        w.process(&request(&all, 7, 8, &n8_badkey), 1010).unwrap(),
        Verdict::Refused("checkpoint signature".into())
    );
    assert!(matches!(w.process("nonsense", 1011).unwrap(), Verdict::Refused(_)));
    // state survived every refusal: still 7, and a fresh Witness over the same dir agrees
    assert_eq!(w.state(ORIGIN).unwrap().unwrap().0, 7);
    let again = witness_over(&w);
    assert_eq!(again.state(ORIGIN).unwrap(), w.state(ORIGIN).unwrap());
    let notes = std::fs::read_dir(w.dir.join("notes").join("plasma-core_testbus_ledger"))
        .unwrap()
        .count();
    assert_eq!(notes, 3, "sizes 3, 5, 7 (the re-sign of 7 overwrote its file)");
}

fn witness_over(w: &Witness) -> Witness {
    Witness {
        name: w.name.clone(),
        sk: w.sk.clone(),
        dir: w.dir.clone(),
        origins: w.origins.clone(),
        git: w.git,
    }
}

#[test]
fn the_git_record_has_one_commit_per_cosignature() {
    if std::process::Command::new("git").arg("--version").output().is_err() {
        eprintln!("git not found, skipping");
        return;
    }
    let ck = SigningKey::from_bytes(&[0xc1; 32]);
    let all = leaves(4);
    let mut w = witness("git", &ck, true);
    for (old, size) in [(0, 2), (2, 3), (3, 4)] {
        let n = note(&ck, size, root_of(&all, size));
        assert!(matches!(
            w.process(&request(&all, old, size, &n), 2000).unwrap(),
            Verdict::Cosigned(_)
        ));
    }
    let out = std::process::Command::new("git")
        .args(["-C", w.dir.to_str().unwrap(), "rev-list", "--count", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "3");
    let log = std::process::Command::new("git")
        .args(["-C", w.dir.to_str().unwrap(), "log", "--format=%s"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&log.stdout).contains("witness plasma-core/testbus/ledger: size 4"));
}
