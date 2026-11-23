// SPDX-License-Identifier: AGPL-3.0-only

//! `trust-apart`: the real bus does not trust the shadow bus's keys, shown from public material.
//!
//! A-135 item 5. The shadow bus is where a ceremony is rehearsed, so its keys have been handled
//! more, and by more hands, than the real bus's ever should be. This check reads only the two
//! buses' public variables (`bus-vars.env`: pin and signed bootstrap entries) and, when given,
//! the key-id lists `registry-count --kids` writes from each bus's verified chains. It reads no
//! key, talks to no bus and writes nothing.
//!
//! It holds when all of these do:
//! * the bus ids differ and the pins differ;
//! * the checkpoint keys differ;
//! * no key of one side is a key of the other, by key id or by public key: admins of every
//!   admin set either file establishes, every key of every identity, every line of a kid list;
//! * no entry of one side verifies under the other side's pin, admin sets and bus id.
//!
//! What it sees is what it is given. A public file holds the entries the bus was started with;
//! an identity enrolled later is seen only through a kid list, and an admin set written later
//! only if its entries are in the file. The output says which of these it had.

use super::R;
use super::lines::Public;
use plasma_core_proto::{registry, svc};

/// One key of one side, and what it is there.
struct Key {
    who: String,
    kid: [u8; 16],
    public: Option<Vec<u8>>,
}

/// One line of a `registry-count --kids` file: the name and the key ids it has now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KidRow {
    pub name: String,
    pub kids: Vec<[u8; 16]>,
}

/// `name status kid_sig kid_kem`, `-` for a key the identity does not have. A line that is not
/// that is an error: a list that cannot be read shows nothing.
pub fn parse_kids(text: &str) -> R<Vec<KidRow>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let bad = || format!("line {} of the kid list is not `name status kid_sig kid_kem`", n + 1);
        let parts: Vec<&str> = line.split(' ').collect();
        let [name, _status, sig, kem] = parts[..] else {
            return Err(bad());
        };
        let mut kids = Vec::new();
        for k in [sig, kem] {
            if k == "-" {
                continue;
            }
            let bytes: [u8; 16] = hex::decode(k).ok().and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
            kids.push(bytes);
        }
        if name.is_empty() {
            return Err(bad());
        }
        out.push(KidRow {
            name: name.to_string(),
            kids,
        });
    }
    Ok(out)
}

fn keys_of(p: &Public, list: &[KidRow]) -> Vec<Key> {
    let mut out = Vec::new();
    for (n, set) in p.sets.iter().enumerate() {
        for (name, kid, public) in &set.members {
            out.push(Key {
                who: format!("admin {name} (admin set {n})"),
                kid: *kid,
                public: Some(public.to_vec()),
            });
        }
    }
    for (name, kid, public) in &p.kids {
        out.push(Key {
            who: format!("identity {name}"),
            kid: *kid,
            public: Some(public.clone()),
        });
    }
    for row in list {
        for kid in &row.kids {
            out.push(Key {
                who: format!("identity {} (kid list)", row.name),
                kid: *kid,
                public: None,
            });
        }
    }
    out
}

/// Why a kid list cannot stand for its bus, if it cannot (pair review B3). An empty list shows
/// nothing. A bus's list names every identity ever enrolled, so one with no line for a
/// bootstrap identity is cut or another bus's; and at least one bootstrap identity must still
/// hold a key its bootstrap entries gave it, which is what ties the list to this bus. (A bus
/// on which every bootstrap identity was since rotated or revoked is refused too: the safe
/// side.)
fn list_fault(p: &Public, list: &[KidRow]) -> Option<String> {
    if list.is_empty() {
        return Some("is empty".to_string());
    }
    let mut names: Vec<&str> = p.kids.iter().map(|k| k.0.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    if let Some(name) = names.iter().find(|n| !list.iter().any(|row| row.name == **n)) {
        return Some(format!("has no line for this bus's bootstrap identity {name}"));
    }
    let tied = list.iter().any(|row| {
        row.kids
            .iter()
            .any(|kid| p.kids.iter().any(|k| k.0 == row.name && k.1 == *kid))
    });
    (!tied).then(|| "holds no key of any of this bus's bootstrap identities".to_string())
}

/// The identities the bootstrap entries enrol (the admins entry and records are not identities).
fn identities(p: &Public) -> usize {
    let mut names: Vec<&str> = p.kids.iter().map(|k| k.0.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    names.len()
}

/// Would `host` accept this chain as its own?
fn verifies_under(subject: &str, chain: &[Vec<u8>], host: &Public) -> bool {
    if subject == registry::SUBJECT_ADMINS {
        registry::verify_admins_chain(chain, &host.pin, &host.bus_id).is_ok()
    } else if svc::Kind::of(subject).is_some() {
        svc::verify_record_chain(subject, chain, &host.sets, &host.bus_id).is_ok()
    } else {
        registry::verify_subject_chain(subject, chain, &host.sets, &host.bus_id).is_ok()
    }
}

/// The lines to print and the findings. Any finding fails the run.
pub fn check(
    real: &Public,
    shadow: &Public,
    real_list: Option<&[KidRow]>,
    shadow_list: Option<&[KidRow]>,
) -> (Vec<String>, Vec<String>) {
    let (mut out, mut bad) = (Vec::new(), Vec::new());

    if real.bus_id == shadow.bus_id {
        bad.push(format!("both files are of bus id {}", real.bus_id));
    } else {
        out.push(format!(
            "ok the bus ids differ: real {}, shadow {}",
            real.bus_id, shadow.bus_id
        ));
    }
    if real.pin == shadow.pin {
        bad.push("the two buses have the same bootstrap pin".to_string());
    } else {
        out.push("ok the bootstrap pins differ".to_string());
    }
    if real.checkpoint.pubkey == shadow.checkpoint.pubkey {
        bad.push("the two buses sign checkpoints with the same key".to_string());
    } else {
        out.push("ok the checkpoint keys differ".to_string());
    }

    let r = keys_of(real, real_list.unwrap_or(&[]));
    let s = keys_of(shadow, shadow_list.unwrap_or(&[]));
    let mut shared = Vec::new();
    for a in &r {
        for b in &s {
            let same_public = matches!((&a.public, &b.public), (Some(x), Some(y)) if x == y);
            if a.kid == b.kid || same_public {
                let line = format!(
                    "the real bus's {} and the shadow bus's {} are one key ({})",
                    a.who,
                    b.who,
                    hex::encode(a.kid)
                );
                if !shared.contains(&line) {
                    shared.push(line);
                }
            }
        }
    }
    if shared.is_empty() {
        out.push(format!(
            "ok no key is on both sides: {} real, {} shadow, by key id and by public key",
            r.len(),
            s.len()
        ));
    }
    bad.append(&mut shared);

    for (from, host, from_name, host_name) in [(shadow, real, "shadow", "real"), (real, shadow, "real", "shadow")] {
        let (mut n, mut crossed) = (0, 0);
        for (subject, chain) in &from.entries {
            if verifies_under(subject, chain, host) {
                crossed += 1;
                bad.push(format!(
                    "the {from_name} bus's entries for {subject} verify under the {host_name} bus's pin and admins"
                ));
            }
            n += chain.len();
        }
        if crossed == 0 {
            out.push(format!(
                "ok {n} {from_name} entries held to the {host_name} bus's pin, admin sets and bus id: none verifies"
            ));
        }
    }

    out.push(format!(
        "-- seen: {} real and {} shadow admin sets, {} real and {} shadow identities from the entries",
        real.sets.len(),
        shadow.sets.len(),
        identities(real),
        identities(shadow),
    ));
    for (list, name, side) in [(real_list, "real", real), (shadow_list, "shadow", shadow)] {
        out.push(match list {
            Some(l) => match list_fault(side, l) {
                None => format!("-- seen: the {name} bus's kid list, {} identities", l.len()),
                Some(why) => {
                    bad.push(format!("the {name} bus's kid list {why}"));
                    format!(
                        "-- NOT seen: identities enrolled on the {name} bus after its bootstrap (its kid list {why})"
                    )
                }
            },
            None => {
                format!("-- NOT seen: identities enrolled on the {name} bus after its bootstrap (no kid list given)")
            }
        });
    }
    (out, bad)
}

#[cfg(test)]
mod tests {
    use super::super::lines::{checkpoint_key_of, public_of};
    use super::super::{admins_entry, enrol_entry, entry_hash, identity};
    use super::*;

    /// A bus's public file from fixed test seeds: `(admin0, admin1, caller, auditor, checkpoint)`.
    /// The seeds are bytes of this file and are keys of nothing.
    fn vars(bus: &str, seeds: [u8; 5]) -> String {
        let [a0, a1, caller, auditor, ck] = seeds.map(|b| [b; 32]);
        let (a0, a1) = (identity("admin0", &a0), identity("admin1", &a1));
        let first = admins_entry(bus, &a0, &a1, 1_800_000_000).unwrap();
        let mut entries = vec![hex::encode(&first)];
        for (name, seed) in [("caller", caller), ("auditor", auditor)] {
            let id = identity(name, &seed);
            entries.push(hex::encode(enrol_entry(bus, &a0, &a1, &id, 1_800_000_000).unwrap()));
        }
        format!(
            "bus_id={bus}\nbootstrap_pin={}\nbootstrap_entries={}\nauditors=auditor\ncheckpoint_key={}\n",
            hex::encode(entry_hash(&first)),
            entries.join(","),
            checkpoint_key_of(&format!("{bus}-ck"), &ck),
        )
    }
    fn public(bus: &str, seeds: [u8; 5]) -> Public {
        public_of(&vars(bus, seeds)).expect("the test's public file verifies")
    }
    fn kid_hex(p: &Public, name: &str) -> String {
        let (_, kid, _) = p.kids.iter().find(|(n, _, _)| n == name).expect("named");
        hex::encode(kid)
    }

    #[test]
    fn two_buses_with_keys_of_their_own_are_apart() {
        let real = public("real-bus", [1, 2, 3, 4, 5]);
        let shadow = public("shadow-bus", [11, 12, 13, 14, 15]);
        let (out, bad) = check(&real, &shadow, None, None);
        assert!(bad.is_empty(), "{bad:?}");
        for want in [
            "ok the bus ids differ: real real-bus, shadow shadow-bus",
            "ok the bootstrap pins differ",
            "ok the checkpoint keys differ",
            "ok no key is on both sides: 6 real, 6 shadow, by key id and by public key",
            "ok 3 shadow entries held to the real bus's pin, admin sets and bus id: none verifies",
            "ok 3 real entries held to the shadow bus's pin, admin sets and bus id: none verifies",
            "-- NOT seen: identities enrolled on the real bus after its bootstrap (no kid list given)",
        ] {
            assert!(out.iter().any(|l| l == want), "no line {want:?} in {out:?}");
        }
        // with each side's own list it says so, and is still apart
        let list = |p: &Public| {
            parse_kids(&format!(
                "caller active {} -\nauditor revoked - -\nlate active {} -\n",
                kid_hex(p, "caller"),
                "ab".repeat(16)
            ))
            .unwrap()
        };
        let (rl, mut sl) = (list(&real), list(&shadow));
        sl[2].kids = vec![[0xcd; 16]];
        let (out, bad) = check(&real, &shadow, Some(&rl), Some(&sl));
        assert!(bad.is_empty(), "{bad:?}");
        assert!(out.contains(&"-- seen: the real bus's kid list, 3 identities".to_string()));
        assert!(
            out.iter()
                .any(|l| l.ends_with("2 real and 2 shadow identities from the entries"))
        );
    }

    /// pair review B3: a list that is empty, cut, or another bus's is a finding and is said NOT
    /// seen; it never turns the check into bootstrap-only under a "seen" line.
    #[test]
    fn a_kid_list_that_is_empty_cut_or_of_another_bus_fails() {
        let real = public("real-bus", [1, 2, 3, 4, 5]);
        let shadow = public("shadow-bus", [11, 12, 13, 14, 15]);
        let own = |p: &Public| {
            parse_kids(&format!(
                "caller active {} -\nauditor active {} -\n",
                kid_hex(p, "caller"),
                kid_hex(p, "auditor")
            ))
            .unwrap()
        };
        let (rl, sl) = (own(&real), own(&shadow));
        assert!(check(&real, &shadow, Some(&rl), Some(&sl)).1.is_empty());
        for (list, why) in [
            (vec![], "is empty"),
            (
                rl[..1].to_vec(),
                "has no line for this bus's bootstrap identity auditor",
            ),
            (sl.clone(), "holds no key of any of this bus's bootstrap identities"),
        ] {
            let (out, bad) = check(&real, &shadow, Some(&list), Some(&sl));
            assert!(
                bad.contains(&format!("the real bus's kid list {why}")),
                "{why}: {bad:?}"
            );
            assert!(
                !out.iter().any(|l| l.starts_with("-- seen: the real bus's kid list")),
                "{out:?}"
            );
            assert!(
                out.iter().any(|l| l.starts_with("-- NOT seen:") && l.contains(why)),
                "{out:?}"
            );
        }
        // the shadow side is held the same way
        let (_, bad) = check(&real, &shadow, Some(&rl), Some(&[]));
        assert_eq!(bad, vec!["the shadow bus's kid list is empty".to_string()]);
    }

    #[test]
    fn the_same_bus_given_twice_fails_every_check() {
        let p = public("one-bus", [1, 2, 3, 4, 5]);
        let (_, bad) = check(&p, &p, None, None);
        let text = bad.join("\n");
        for part in [
            "both files are of bus id one-bus",
            "the same bootstrap pin",
            "checkpoints with the same key",
            "the real bus's admin admin0 (admin set 0) and the shadow bus's admin admin0 (admin set 0) are one key",
            "the real bus's identity caller and the shadow bus's identity caller are one key",
            &format!(
                "the shadow bus's entries for {} verify under the real bus's pin and admins",
                registry::SUBJECT_ADMINS
            ),
            "the shadow bus's entries for caller verify under the real bus's pin and admins",
        ] {
            assert!(text.contains(part), "no {part:?} in {text}");
        }
    }

    #[test]
    fn one_shared_key_is_found_where_no_entry_crosses() {
        // the real bus was started with the shadow bus's second admin key: the bus ids and pins
        // differ and no entry of one verifies under the other, and it is still not apart
        let shadow = public("shadow-bus", [11, 12, 13, 14, 15]);
        let real = public("real-bus", [1, 12, 3, 4, 5]);
        let (out, bad) = check(&real, &shadow, None, None);
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert!(bad[0].starts_with(
            "the real bus's admin admin1 (admin set 0) and the shadow bus's admin admin1 (admin set 0) are one key"
        ));
        assert!(
            out.iter()
                .any(|l| l.starts_with("ok 3 shadow entries held to the real bus"))
        );

        // the shadow bus's caller key enrolled on the real bus under another name is one key too
        let real = public("real-bus", [1, 2, 13, 4, 5]);
        let (_, bad) = check(&real, &shadow, None, None);
        assert_eq!(bad.len(), 2, "a signing and a sealing key: {bad:?}");
        assert!(bad[0].contains("identity caller and the shadow bus's identity caller are one key"));

        // the shadow bus's checkpoint key signing the real bus's checkpoints
        let real = public("real-bus", [1, 2, 3, 4, 15]);
        let (_, bad) = check(&real, &shadow, None, None);
        assert_eq!(
            bad,
            vec!["the two buses sign checkpoints with the same key".to_string()]
        );

        // a shadow key enrolled on the real bus after its bootstrap is seen through the kid list,
        // and a shadow admin key in use as a real identity key is seen as well
        let real = public("real-bus", [1, 2, 3, 4, 5]);
        let admin_kid = hex::encode(shadow.sets[0].members[0].1);
        let list = parse_kids(&format!(
            "caller active {} -\nauditor active - -\nworker active {} -\nother suspended - {admin_kid}\n",
            kid_hex(&real, "caller"),
            kid_hex(&shadow, "auditor")
        ))
        .unwrap();
        let (_, bad) = check(&real, &shadow, Some(&list), None);
        let text = bad.join("\n");
        assert_eq!(bad.len(), 2, "{text}");
        assert!(text.contains("identity worker (kid list) and the shadow bus's identity auditor are one key"));
        assert!(text.contains("identity other (kid list) and the shadow bus's admin admin0 (admin set 0) are one key"));
    }

    #[test]
    fn a_kid_list_that_cannot_be_read_shows_nothing() {
        let kid = "ab".repeat(16);
        assert_eq!(
            parse_kids(&format!("a active {kid} -\nb revoked - -\n")).unwrap(),
            vec![
                KidRow {
                    name: "a".into(),
                    kids: vec![[0xab; 16]]
                },
                KidRow {
                    name: "b".into(),
                    kids: vec![]
                }
            ]
        );
        assert_eq!(parse_kids("").unwrap(), vec![]);
        for text in [
            format!("a active {kid}\n"),
            format!("a active {kid} - extra\n"),
            format!("a active {} -\n", &kid[..30]),
            format!("a active {kid} zz\n"),
            format!(" active {kid} -\n"),
            format!("a active {kid} -\n\n"),
        ] {
            let e = parse_kids(&text).unwrap_err();
            assert!(e.contains("of the kid list is not"), "{e}");
            assert!(!e.contains(&kid), "the error quotes the line");
        }
    }
}
