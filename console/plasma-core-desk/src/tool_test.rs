// SPDX-License-Identifier: AGPL-3.0-only

//! The operator's list tool (`tools/device-list.sh`) and the desk agree: what the tool signs
//! the desk takes, the code the tool shows is the code the desk computes, and what the tool
//! refuses leaves the folder as it was.
//!
//! The tool needs `ssh-keygen`. Where there is none the test says so and stops: it has then
//! shown nothing.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::fixtures as fx;
use crate::list::{self, Keeper};
use crate::sshsig::Signer;

struct Tool {
    key: PathBuf,
    dir: PathBuf,
    /// A folder first on the tool's PATH: a `curl` that answers as the desk would.
    bin: PathBuf,
}

impl Tool {
    /// Run one command on the folder. Whether it ended well, and everything it printed.
    fn run(&self, command: &str, key: &Path, more: &[&str]) -> (bool, String) {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/device-list.sh");
        let path = format!("{}:{}", self.bin.display(), std::env::var("PATH").unwrap_or_default());
        let out = Command::new("bash")
            .arg(script)
            .arg(command)
            .arg(&self.dir)
            .arg("--key")
            .arg(key)
            .args(more)
            .env("PATH", path)
            .stdin(Stdio::null())
            .output()
            .expect("bash runs the tool");
        let mut said = String::from_utf8_lossy(&out.stdout).into_owned();
        said.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.success(), said)
    }

    fn ok(&self, command: &str, more: &[&str]) -> String {
        let (ok, said) = self.run(command, &self.key, more);
        assert!(ok, "{command} {more:?}: {said}");
        said
    }

    fn refused(&self, command: &str, more: &[&str], why: &str) {
        let (ok, said) = self.run(command, &self.key, more);
        assert!(
            !ok && said.contains(why),
            "{command} {more:?}: want a refusal with {why:?}, got {said}"
        );
    }
}

fn new_key(path: &Path) -> bool {
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "a test's signing key", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .status();
    matches!(made, Ok(status) if status.success())
}

#[test]
fn what_the_list_tool_signs_the_desk_takes() {
    let work = fx::folder("list-tool");
    let tool = Tool {
        key: work.join("signing-key"),
        dir: work.join("list"),
        bin: work.join("bin"),
    };
    if !new_key(&tool.key) {
        eprintln!("SKIPPED: no ssh-keygen here, so the list tool was not run");
        return;
    }
    let store = work.join("store");
    for dir in [&tool.dir, &tool.bin, &store] {
        std::fs::create_dir(dir).unwrap();
    }
    let public = std::fs::read_to_string(tool.key.with_extension("pub")).unwrap();
    let mut keeper = Keeper::open(Signer::parse(public.trim()).unwrap(), 6, &store).unwrap();
    let number = |keeper: &Keeper| keeper.list().map(|l| (l.number, l.devices.len()));

    let mac = list::line("mac", fx::MAC_ID, fx::MAC_KEY, 1);
    let phone = list::line("phone", fx::PHONE_ID, fx::PHONE_KEY, 1);
    let tablet = list::line("tablet", fx::TABLET_ID, fx::TABLET_KEY, 1);

    // An empty folder: the first list needs its number said.
    tool.refused("add", &["--line", &mac, "--yes"], "--first");
    tool.refused("show", &[], "holds no device list");
    assert!(!tool.dir.join(list::LIST_FILE).exists());

    // The first list. The tool shows the code the desk computes for the same key.
    let said = tool.ok("add", &["--line", &mac, "--first", "6", "--yes"]);
    assert!(said.contains(fx::MAC_CODE), "{said}");
    assert!(said.contains("device list number 6, signed "), "{said}");
    assert_eq!(keeper.look(&tool.dir), Some(Ok(true)));
    assert_eq!(number(&keeper), Some((6, 1)));
    let taken = keeper.list().unwrap();
    assert_eq!(taken.ends - taken.signed, list::LIFE, "30 days from its signing");
    assert_eq!(taken.devices[0].name, "mac");

    // A key fetched from the desk by its code. The desk here is a `curl` that answers as the
    // desk does for a waiting key: with the tablet's line, whatever code was asked for.
    let answer = format!(
        r#"{{"name":"tablet","code":"{}","line":"{tablet}","synced":true,"asked":"2026-12-23T20:00:00Z"}}"#,
        fx::TABLET_CODE
    );
    let curl = tool.bin.join("curl");
    std::fs::write(&curl, format!("#!/bin/sh\ncat <<'END'\n{answer}\nEND\n")).unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let desk = ["--desk", "https://console.test", "--yes", "--code"];
    // The device shows another code than the key that came back has: nothing is signed.
    tool.refused(
        "add",
        &[desk[0], desk[1], desk[2], desk[3], fx::MAC_CODE],
        "another key than the one the device shows",
    );
    tool.refused(
        "add",
        &[desk[0], desk[1], desk[2], desk[3], "0346"],
        "six groups of four",
    );
    tool.refused(
        "add",
        &["--desk", "http://console.test", "--code", fx::TABLET_CODE, "--yes"],
        "https://",
    );
    assert_eq!(keeper.look(&tool.dir), None, "the folder is as it was");
    let said = tool.ok("add", &[desk[0], desk[1], desk[2], desk[3], fx::TABLET_CODE]);
    assert!(said.contains("the same as the code given with --code"), "{said}");
    assert_eq!(keeper.look(&tool.dir), Some(Ok(true)));
    assert_eq!(number(&keeper), Some((7, 2)));

    // A synced passkey stands on the list as one key on several devices. The page gives the
    // first list's number until the desk has a list; a folder that holds one goes on from it.
    let said = tool.ok("add", &["--line", &phone, "--devices", "2", "--first", "6", "--yes"]);
    assert!(said.contains("one key on 2 device(s)"), "{said}");
    assert!(said.contains("goes on from list number 7"), "{said}");
    assert_eq!(keeper.look(&tool.dir), Some(Ok(true)));
    assert_eq!(number(&keeper), Some((8, 3)));
    assert_eq!(keeper.list().unwrap().devices[2].devices, 2);

    // What the tool does not sign.
    tool.refused("add", &["--line", &phone, "--yes"], "already names a device phone");
    let twin = list::line("twin", "AAAA", fx::PHONE_KEY, 1);
    tool.refused("add", &["--line", &twin, "--yes"], "already holds this key");
    let again = list::line("again", fx::MAC_ID, fx::TABLET_KEY, 1);
    tool.refused("add", &["--line", &again, "--yes"], "already holds this credential id");
    let new = list::line("new", "AAAA", fx::TABLET_KEY, 1);
    tool.refused("add", &["--line", &new, "--first", "10", "--yes"], "under number 10");
    tool.refused("add", &["--line", &new, "--first", "x", "--yes"], "--first is a number");
    for bad in [
        "device Mac es256 AAAA BBBB read 1".to_string(),
        list::line("new", "AAAA", "BBBB", 1),
        list::line("new", "AAAA", &fx::TABLET_KEY.replacen('B', "A", 1), 1),
        list::line("new", "AA AA", fx::TABLET_KEY, 1),
        list::line("new", "AAAA", fx::TABLET_KEY, 0),
        format!("{} ", list::line("new", "AAAA", fx::TABLET_KEY, 1)),
        format!("device new es256 AAAA {} send 1", fx::TABLET_KEY),
    ] {
        let (ok, said) = tool.run("add", &tool.key, &["--line", &bad, "--yes"]);
        assert!(!ok, "{bad}: {said}");
    }
    tool.refused(
        "add",
        &["--line", &twin, "--devices", "100", "--yes"],
        "--devices is 1 to 99",
    );
    tool.refused("remove", &["--name", "nobody", "--yes"], "names no device nobody");
    tool.refused("remove", &["--yes"], "remove needs --name");
    tool.refused("renew", &["--yes", "--force"], "not a flag");
    tool.refused("forget", &["--yes"], "device-list.sh");
    assert_eq!(keeper.look(&tool.dir), None, "the folder is as it was");

    // Remove a device: the next list is without it, and the desk drops it.
    let said = tool.ok("remove", &["--name", "tablet", "--yes"]);
    assert!(said.contains("device list number 9, signed "), "{said}");
    assert_eq!(keeper.look(&tool.dir), Some(Ok(true)));
    assert_eq!(number(&keeper), Some((9, 2)));
    assert!(keeper.list().unwrap().device(fx::TABLET_ID).is_none());

    // Renew: the same devices under the next number.
    tool.ok("renew", &["--yes"]);
    assert_eq!(keeper.look(&tool.dir), Some(Ok(true)));
    assert_eq!(number(&keeper), Some((10, 2)));
    let said = tool.ok("show", &[]);
    assert!(
        said.contains("device list number 10, signed ") && said.contains(fx::MAC_CODE),
        "{said}"
    );
    assert!(said.contains("signed with "), "{said}");

    // Every list before is kept.
    for n in 6..=9 {
        assert!(tool.dir.join(format!("history/device-list.{n}")).is_file(), "list {n}");
        assert!(
            tool.dir.join(format!("history/device-list.sig.{n}")).is_file(),
            "signature {n}"
        );
    }

    // A list this key did not sign is not built on: not with another key, and not after a
    // change by hand.
    let other = work.join("other-key");
    assert!(new_key(&other));
    let (ok, said) = tool.run("renew", &other, &["--yes"]);
    assert!(!ok && said.contains("is not built on"), "{said}");
    // The page's line looks for the key's public file; when there is none, `--key` is empty.
    let (ok, said) = tool.run("renew", Path::new(""), &["--yes"]);
    assert!(!ok && said.contains("--key is empty"), "{said}");
    let file = tool.dir.join(list::LIST_FILE);
    let signed = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("{signed}{tablet}\n")).unwrap();
    tool.refused("renew", &["--yes"], "is not built on");
    tool.refused("show", &[], "is not built on");
    assert!(
        matches!(keeper.look(&tool.dir), Some(Err(_))),
        "and the desk refuses it too"
    );
    assert_eq!(number(&keeper), Some((10, 2)), "the list in force stays");
}
