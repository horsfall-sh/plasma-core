// SPDX-License-Identifier: AGPL-3.0-only

//! `spec/vectors/call/path.json` (`docs/a119-contract.md` §11): the Rust matcher agrees with the
//! independent Python reference on every path, pattern, match and decision.

use serde::Deserialize;
use std::path::PathBuf;
use plasma_core_proto::path::{self, Class, Effect, Rule};

#[derive(Deserialize)]
struct RuleJson {
    id: String,
    effect: String,
    who: Vec<String>,
    path: String,
    classes: Vec<String>,
}
#[derive(Deserialize)]
struct File {
    rules: Vec<RuleJson>,
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    name: String,
    inputs: serde_json::Value,
    expected: serde_json::Value,
}

#[test]
fn call_path_vectors() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/call/path.json");
    let f: File = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    let rules: Vec<Rule> = f
        .rules
        .iter()
        .map(|r| Rule {
            id: r.id.clone(),
            effect: Effect::parse(&r.effect).unwrap(),
            who: r.who.clone(),
            path: r.path.clone(),
            classes: r.classes.iter().map(|c| Class::parse(c).unwrap()).collect(),
        })
        .collect();
    for r in &rules {
        assert_eq!(r.invalid_field(), None, "rule {}", r.id);
    }
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_else(|| panic!("missing {k}")).to_string();
    let (mut paths, mut patterns, mut matches, mut decisions, mut bytes, mut checked) = (0, 0, 0, 0, 0, 0);
    for v in &f.vectors {
        let n = &v.name;
        if n.starts_with("pathbytes-") {
            let b = hex::decode(s(&v.inputs, "path_hex")).unwrap();
            assert_eq!(path::code_for_bytes(&b), v.expected["code"].as_str(), "{n}");
            bytes += 1;
        } else if n.starts_with("rule-") {
            let r: RuleJson = serde_json::from_value(v.inputs["rule"].clone()).unwrap();
            let want = v.expected["field"].as_str();
            // An effect or class the types cannot hold is refused at decode, before `invalid_field`.
            let got = match (
                Effect::parse(&r.effect),
                r.classes.iter().map(|c| Class::parse(c)).collect::<Option<Vec<_>>>(),
            ) {
                (None, _) => Some("effect"),
                (Some(effect), classes) => {
                    let rule = Rule {
                        id: r.id,
                        effect,
                        who: r.who,
                        path: r.path,
                        classes: classes.clone().unwrap_or_default(),
                    };
                    rule.invalid_field()
                        .or(if classes.is_none() { Some("classes") } else { None })
                }
            };
            assert_eq!(got, want, "{n}");
            checked += 1;
        } else if n.starts_with("path-") {
            assert_eq!(path::valid_path(&s(&v.inputs, "path")), v.expected["valid"], "{n}");
            paths += 1;
        } else if n.starts_with("pattern-") {
            assert_eq!(
                path::valid_pattern(&s(&v.inputs, "pattern")),
                v.expected["valid"],
                "{n}"
            );
            patterns += 1;
        } else if n.starts_with("match-") {
            let got = path::matches(&s(&v.inputs, "pattern"), &s(&v.inputs, "path"));
            assert_eq!(got, v.expected["match"], "{n}");
            matches += 1;
        } else if n.starts_with("decide-") {
            let groups: Vec<String> = serde_json::from_value(v.inputs["groups"].clone()).unwrap();
            let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
            let d = path::decide(
                &rules,
                &s(&v.inputs, "identity"),
                &groups,
                &s(&v.inputs, "path"),
                Class::parse(&s(&v.inputs, "class")).unwrap(),
            );
            assert_eq!(d.allowed(), v.expected["allow"], "{n}");
            assert_eq!(d.rule(), v.expected["rule"].as_str(), "{n}");
            assert_eq!(d.code(), v.expected["code"].as_str(), "{n}");
            decisions += 1;
        } else {
            panic!("unknown vector {n}");
        }
    }
    assert_eq!(
        (paths, patterns, matches, decisions, bytes, checked),
        (39, 21, 16, 13, 4, 21)
    );
}
