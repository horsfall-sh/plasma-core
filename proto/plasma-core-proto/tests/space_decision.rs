// SPDX-License-Identifier: AGPL-3.0-only

//! Gate R-G1 (A-120): the rights decision against `spec/vectors/space/decision.json`, the one
//! file that specifies it. Every vector is run; none is skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::Value;
use plasma_core_proto::path::{Class, Effect, Rule};
use plasma_core_proto::space_decision::{Need, Right, Space, Tool, Who, World, decide};

fn file() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/space/decision.json");
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("not a list: {v}"))
}

fn fields(v: &Value) -> &serde_json::Map<String, Value> {
    v.as_object().unwrap_or_else(|| panic!("not an object: {v}"))
}

/// `None` for a record marked unreadable: to the decision that is a space that is not there.
fn space(v: &Value) -> Option<Space> {
    if v.get("unreadable").is_some_and(|u| u == &Value::Bool(true)) {
        return None;
    }
    let class = text(&v["class"]);
    assert!(["topic", "conversation", "inbox"].contains(&class), "class {class}");
    Some(Space {
        conversation: class == "conversation",
        parties: list(&v["parties"])
            .iter()
            .map(|e| {
                let who = Who::parse(text(&e[0])).unwrap_or_else(|| panic!("who {}", e[0]));
                let rights = list(&e[1]).iter().map(|r| Right::parse(text(r)).unwrap()).collect();
                (who, rights)
            })
            .collect(),
        indexer: v["indexer"].as_str().map(str::to_string),
        leaves: list(&v["leaves"]).iter().map(|l| text(l).to_string()).collect(),
    })
}

#[test]
fn decision_vectors() {
    let f = file();
    assert_eq!(text(&f["suite"]), "plasma-core/1");

    let tools: BTreeMap<String, (Need, Class)> = fields(&f["tools"])
        .iter()
        .map(|(name, t)| {
            let need = Need::parse(text(&t["right"])).unwrap_or_else(|| panic!("right of {name}"));
            let class = Class::parse(text(&t["class"])).unwrap_or_else(|| panic!("class of {name}"));
            (name.clone(), (need, class))
        })
        .collect();
    let live: BTreeSet<String> = fields(&f["identities"])
        .iter()
        .filter(|(_, state)| text(state) == "live")
        .map(|(id, _)| id.clone())
        .collect();
    let roles: BTreeMap<String, BTreeSet<String>> = fields(&f["groups"])
        .iter()
        .map(|(g, m)| (g.clone(), list(m).iter().map(|x| text(x).to_string()).collect()))
        .collect();
    let rules: Vec<Rule> = list(&f["rules"])
        .iter()
        .map(|r| Rule {
            id: text(&r["id"]).to_string(),
            effect: Effect::parse(text(&r["effect"])).unwrap(),
            who: list(&r["who"]).iter().map(|w| text(w).to_string()).collect(),
            path: text(&r["path"]).to_string(),
            classes: list(&r["classes"])
                .iter()
                .map(|c| Class::parse(text(c)).unwrap())
                .collect(),
        })
        .collect();
    // One rule of the file is outside the contract's pattern grammar (six segments): the
    // registry would refuse it, and a rule that is not valid never applies. It stays in, so
    // the decision is shown not to apply it; any other invalid rule is a mistake in the file.
    let invalid: Vec<&str> = rules
        .iter()
        .filter(|r| r.invalid_field().is_some())
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(invalid, ["c-trailing"]);
    let spaces: BTreeMap<String, Option<Space>> = fields(&f["spaces"])
        .iter()
        .map(|(n, s)| (n.clone(), space(s)))
        .collect();

    let vectors = list(&f["vectors"]);
    assert!(vectors.len() >= 60, "gate R-G1 asks for 60 or more: {}", vectors.len());
    let (mut decided, mut at_identity, mut wrong) = (0, 0, Vec::new());
    for v in vectors {
        let name = text(&v["name"]);
        let (caller, at, tool) = (
            text(&v["inputs"]["caller"]),
            text(&v["inputs"]["space"]),
            text(&v["inputs"]["tool"]),
        );
        let want = &v["expected"];
        // A caller that is not live is refused before this decision (reading A4). The vector
        // then asserts only that: the file must agree that the caller is not live.
        if want.get("stage").is_some() {
            assert_eq!(text(&want["stage"]), "identity", "{name}");
            assert!(!live.contains(caller), "{name}: {caller} is live");
            assert_eq!(want["allow"], Value::Bool(false), "{name}");
            at_identity += 1;
            continue;
        }
        assert!(
            live.contains(caller),
            "{name}: {caller} is not live and no stage says so"
        );
        let (need, class) = *tools.get(tool).unwrap_or_else(|| panic!("{name}: tool {tool}"));
        let world = World {
            space: spaces.get(at).and_then(Option::as_ref),
            roles: &roles,
            rules: &rules,
            live: &live,
        };
        let got = decide(
            &world,
            caller,
            at,
            &Tool {
                name: tool,
                need,
                class,
            },
        );
        let same = want["allow"] == Value::Bool(got.allowed())
            && want["code"].as_str() == got.code()
            && want["rule"].as_str() == got.rule();
        if !same {
            wrong.push(format!("{name}: want {want}, got {got:?}"));
        }
        if v["negative"] != Value::Bool(!got.allowed()) {
            wrong.push(format!("{name}: `negative` disagrees with {got:?}"));
        }
        decided += 1;
    }
    assert!(
        wrong.is_empty(),
        "{} of {decided} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(decided + at_identity, vectors.len());
    assert!(
        decided >= 60 && at_identity >= 1,
        "{decided} decided, {at_identity} at identity"
    );
}
