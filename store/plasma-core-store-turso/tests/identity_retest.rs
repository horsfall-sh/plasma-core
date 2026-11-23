// SPDX-License-Identifier: AGPL-3.0-only

//! kingsguard's re-test of R-STORE-L1 §9 item 6 — the adopt tool at `@170d55c` (D56).
//!
//! `identity.rs` already asserts the tool's happy paths and its four refusals. These are the
//! three claims it leaves unasserted, each written as the claim the design makes rather than as
//! the behaviour the code happens to have, so a failure here is a statement about the design:
//!
//! 1. D56 and the doc comment say both refusals are made "before the engine is asked to open
//!    anything", so "a mistyped path leaves no empty database behind". `identity.rs` proves that
//!    for a path that does not exist; for a path that exists and is empty it checks only the
//!    message. The engine is in fact opened first, so this asserts what the file looks like
//!    afterwards.
//! 2. "Running it twice is a no-op" and the inner comment "Nothing is written, which is what
//!    twice is a no-op means". `identity.rs` proves it with the manifest present. With the
//!    manifest absent — the restore this tool exists for — the second run writes one, and the
//!    operator-facing line still says nothing changed.
//! 3. The manifest is an unauthenticated *input to a write*: it names the lineage stamped into
//!    `meta`. This is the precondition under which that lets one file adopt another's audience.

mod rig;

use rig::world;
use plasma_core_store::block_on;
use plasma_core_store_turso::{Adopted, Cipher, DbKey, ManifestState, adopt_instance, connect, open_database};

fn open(path: &str, key: &DbKey, now: i64) -> Result<plasma_core_store_turso::Identity, String> {
    block_on(async {
        open_database(path, Cipher::Aes256Gcm, key, now, "plasma-core-test")
            .await
            .map(|(_db, id)| id)
            .map_err(|e| e.to_string())
    })
}

fn adopt_tool(path: &str, key: &DbKey, now: i64) -> Result<Adopted, String> {
    block_on(async {
        adopt_instance(path, Cipher::Aes256Gcm, key, now, "plasma-core-test")
            .await
            .map_err(|e| e.to_string())
    })
}

fn forget_instance(path: &str, key: &DbKey) {
    block_on(async {
        let (db, _) = open_database(path, Cipher::Aes256Gcm, key, 1000, "plasma-core-test")
            .await
            .unwrap();
        let c = connect(&db).await.unwrap();
        c.execute("DELETE FROM meta WHERE key = 'instance'", ()).await.unwrap();
    });
}

fn exists(p: &str) -> bool {
    std::path::Path::new(p).exists()
}

/// Claim 1: refusing an empty file must leave that file exactly as it was.
///
/// The operator's mistyped path is as likely to name an empty file as no file — a `touch`, a
/// `>` in the wrong shell, a 0-byte leftover of a previous refusal — and the design's answer to
/// both is the same sentence: refuse before the engine opens anything, so nothing is left behind.
#[test]
#[ignore = "R-STORE-L1 T1 open"]
fn refusing_an_empty_file_must_not_initialise_the_file_it_refuses() {
    let w = world("retest-adopt-empty-artifacts", Cipher::Aes256Gcm);
    let empty = w.path("empty");
    std::fs::write(&empty, b"").unwrap();

    let e = adopt_tool(&empty, &w.key(), 1000).expect_err("must refuse an empty file");
    assert!(e.contains("nothing to adopt"), "{e}");

    let len = std::fs::metadata(&empty).unwrap().len();
    assert_eq!(
        len, 0,
        "the run that refused this path left {len} bytes in it: the engine was opened before the \
         emptiness check, so the refusal is not the \"before anything is opened\" refusal D56 \
         claims, and the wrong path now holds a database a server would create and stamp"
    );
    for suffix in ["-wal", "-shm"] {
        let side = format!("{empty}{suffix}");
        assert!(!exists(&side), "the refusal left {side} beside the file it refused");
    }
    assert!(
        !exists(&format!("{empty}.manifest.json")),
        "the refusal wrote a manifest for a database it would not adopt"
    );
}

/// Claim 2: a second run is a no-op — including the second run this tool exists for, where the
/// label is the thing that was lost.
#[test]
#[ignore = "R-STORE-L1 T2 open"]
fn a_second_run_that_writes_the_lost_manifest_must_not_report_nothing_changed() {
    let w = world("retest-adopt-second-run", Cipher::Aes256Gcm);
    let path = w.path("bus");
    let born = open(&path, &w.key(), 1000).expect("create");
    let mpath = format!("{path}.manifest.json");

    forget_instance(&path, &w.key());
    let first = adopt_tool(&path, &w.key(), 2000).expect("adopt");
    assert!(first.stamped);
    assert_eq!(first.identity.instance, born.instance);

    // The case the tool exists for: the label did not survive the restore.
    std::fs::remove_file(&mpath).unwrap();
    let again = adopt_tool(&path, &w.key(), 3000).expect("second run");

    assert!(!again.stamped, "meta.instance is there, so nothing is stamped");
    assert!(exists(&mpath), "and the manifest is repaired, which is the useful half");
    assert_ne!(
        again.identity.manifest,
        ManifestState::Written,
        "this run wrote a manifest while reporting stamped=false, and `examples/adopt-instance.rs` \
         chooses its operator-facing line on `stamped` alone: it prints \"already adopted … nothing \
         changed\" over a file it just created. The write is right; the sentence is not."
    );
}

/// Claim 3: the manifest beside the file names the lineage — and it is unauthenticated.
///
/// `meta.instance` is what the audience is built from, so a label that chooses it chooses which
/// tokens the file will accept. This is the precondition, stated as a test: two databases the one
/// server can open, and A's label moved beside unstamped B.
#[test]
#[ignore = "R-STORE-L1 T3 open"]
fn a_moved_label_makes_a_second_file_adopt_the_first_ones_audience() {
    let w = world("retest-adopt-lineage-graft", Cipher::Aes256Gcm);
    let a = w.path("a");
    let b = w.path("b");
    let id_a = open(&a, &w.key(), 1000).expect("create a");
    let id_b = open(&b, &w.key(), 1000).expect("create b");
    assert_ne!(id_a.instance, id_b.instance, "two files, two lineages");

    // B loses its identity row (the state the tool is for) and is given A's label. Both files are
    // openable by the one key, so nothing in the pages refuses this.
    forget_instance(&b, &w.key());
    std::fs::copy(format!("{a}.manifest.json"), format!("{b}.manifest.json")).unwrap();

    let done = adopt_tool(&b, &w.key(), 2000).expect("the tool accepts the label it was given");
    assert_ne!(
        done.identity.instance,
        id_a.instance,
        "B adopted A's lineage from a file anyone who can write the volume can write, so a token \
         minted for A's audience ({}) is now accepted by B. The tool prints the instance it took, \
         which is the whole mitigation, and the operator has nothing beside it to compare.",
        id_a.audience("plasma-core-test")
    );
}
