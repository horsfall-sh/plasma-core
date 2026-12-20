// SPDX-License-Identifier: AGPL-3.0-only

//! Gate R-G11 (A-120), the part of it that is the rights decision: every cell of
//! `spec/vectors/space/matrix.json` and every row of its `after_leave` list, against
//! `space_decision::decide`. None is skipped.
//!
//! What is **not** tested here: the `sequences` of the file. They need a store (asks, answers,
//! heads) and belong to the server's test.
//!
//! The decision knows nothing of a tool's `classes` or `no_squire` mark: those are a second
//! step, taken only after the right is held (the file's note B1). This test takes that step
//! itself, from the file's own block, so that a cell refused with no code named is shown to be
//! one where the decision allowed and the tool's row refused, and never the other way round.
//!
//! A row may also carry `arg_right`: with that argument at that value the tool needs another
//! right **instead of** the row's own (`mark` with `lane` = `ask` needs `ask`, not `read`).
//! Choosing the need from the call's arguments is the caller's step too, and is taken here
//! from the block in the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use plasma_core_proto::path::Class;
use plasma_core_proto::space_decision::{Decision, Need, Right, Space, Tool, Who, World, decide};
use serde_json::Value;

const CALLER: &str = "caller";
const OWNER: &str = "owner";
const INDEXER: &str = "indexer-3";

fn file() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/space/matrix.json");
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn list(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("not a list: {v}"))
}

/// One row of the R3.2 block.
struct Row {
    need: Need,
    /// (argument, value, the right needed instead).
    arg_need: Option<(String, String, Need)>,
    classes: Option<Vec<String>>,
    no_squire: bool,
}

/// The fixture of the file's note B7: an owner with read and write that is not the caller, one
/// entry by id for the caller holding exactly the right set (no entry for the empty set: a
/// record with an empty `rights` list is not valid), no `*` entry, and the indexer a third
/// identity, or the caller for the right set `indexer`.
fn fixture(class: &str, rights: &Value, left: bool) -> Space {
    let mut parties = vec![(Who::Id(OWNER.into()), vec![Right::Read, Right::Write])];
    let indexer = match rights {
        Value::Null => CALLER,
        held => {
            let held: Vec<Right> = list(held).iter().map(|r| Right::parse(text(r)).unwrap()).collect();
            if !held.is_empty() {
                parties.push((Who::Id(CALLER.into()), held));
            }
            INDEXER
        }
    };
    Space {
        conversation: class == "conversation",
        parties,
        indexer: Some(indexer.to_string()),
        leaves: if left {
            BTreeSet::from([CALLER.to_string()])
        } else {
            BTreeSet::new()
        },
    }
}

#[test]
fn matrix_cells_and_after_leave() {
    let f = file();
    assert_eq!(text(&f["suite"]), "plasma-core/1");

    let rows: BTreeMap<String, Row> = list(&f["block"]["space_tools"])
        .iter()
        .map(|t| {
            let name = text(&t["tool"]);
            let row = Row {
                need: Need::parse(text(&t["right"])).unwrap_or_else(|| panic!("right of {name}")),
                arg_need: t.get("arg_right").map(|a| {
                    let need = Need::parse(text(&a["right"])).unwrap_or_else(|| panic!("arg right of {name}"));
                    (text(&a["arg"]).to_string(), text(&a["value"]).to_string(), need)
                }),
                classes: t
                    .get("classes")
                    .map(|c| list(c).iter().map(|x| text(x).to_string()).collect()),
                no_squire: t.get("no_squire").is_some_and(|b| b == &Value::Bool(true)),
            };
            (name.to_string(), row)
        })
        .collect();
    let classes: Vec<&str> = list(&f["classes"]).iter().map(text).collect();
    let sets = f["right_sets"].as_object().unwrap();

    let roles = BTreeMap::new();
    let live: BTreeSet<String> = [CALLER, OWNER, INDEXER].iter().map(|s| s.to_string()).collect();

    let cells = list(&f["cells"]);
    let after = list(&f["after_leave"]);
    // Every class, right set, tool (once more for a tool with an `arg_right`) and both
    // columns: the matrix is whole.
    let variants = rows.len() + rows.values().filter(|r| r.arg_need.is_some()).count();
    assert_eq!(cells.len(), classes.len() * sets.len() * variants * 2);
    assert!(!after.is_empty());

    let (mut wrong, mut by_row, mut by_arg, mut seen) = (Vec::new(), 0, 0, BTreeSet::new());
    for (cell, left) in cells.iter().map(|c| (c, false)).chain(after.iter().map(|c| (c, true))) {
        let (class, set, tool) = (text(&cell["class"]), text(&cell["rights"]), text(&cell["tool"]));
        let squire = cell["squire"].as_bool().unwrap();
        let args = cell.get("args").map(|a| a.to_string()).unwrap_or_default();
        let at = format!("{class}/{set}/{tool}{args}/squire={squire}/left={left}");
        assert!(classes.contains(&class), "{at}");
        assert!(seen.insert(at.clone()), "{at}: twice in the file");
        if left {
            assert_eq!(class, "conversation", "{at}: only a conversation can be left");
        }
        let row = rows.get(tool).unwrap_or_else(|| panic!("{at}: tool"));
        // The need of this call: the row's, or the `arg_right` one when the cell carries exactly
        // that argument. A cell with any other argument is a mistake in the file.
        let need = match (cell.get("args"), &row.arg_need) {
            (None, _) => row.need,
            (Some(a), Some((arg, value, need)))
                if a.as_object().is_some_and(|o| o.len() == 1) && a[arg.as_str()].as_str() == Some(value.as_str()) =>
            {
                by_arg += 1;
                *need
            }
            (Some(a), _) => panic!("{at}: arguments {a} that no row names"),
        };
        let space = fixture(class, sets.get(set).unwrap_or_else(|| panic!("{at}: right set")), left);
        let world = World {
            space: Some(&space),
            roles: &roles,
            rules: &[],
            live: &live,
        };
        // The path class is read by deny rules only, and the fixture has none.
        let got = decide(
            &world,
            CALLER,
            "t",
            &Tool {
                name: tool,
                need,
                class: Class::Read,
            },
        );
        // The second step, taken only when the right is held.
        let row_refuses =
            row.classes.as_ref().is_some_and(|c| !c.iter().any(|x| x == class)) || (squire && row.no_squire);
        let want = (
            cell["allow"].as_bool().unwrap(),
            cell["code"].as_str(),
            cell["code_open"].as_bool().unwrap(),
        );
        let have = match (&got, row_refuses) {
            (Decision::Allow, false) => (true, None, false),
            (Decision::Allow, true) => {
                by_row += 1;
                (false, None, true)
            }
            (refused, _) => (false, refused.code(), false),
        };
        if want != have {
            wrong.push(format!("{at}: want {want:?}, got {have:?} ({got:?})"));
        }
        if left && got != Decision::AclDenied {
            wrong.push(format!("{at}: served after leave: {got:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        cells.len() + after.len(),
        wrong.join("\n")
    );
    // The cells the decision allows and the tool's row refuses exist, so the second step is run.
    assert!(by_row > 0);
    // And the cells whose need comes from an argument exist whenever a row has one.
    assert_eq!(by_arg > 0, rows.values().any(|r| r.arg_need.is_some()));
}
