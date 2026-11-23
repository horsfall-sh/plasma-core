// SPDX-License-Identifier: AGPL-3.0-only

//! The space handler on the in-memory stores: create, the read tools, append and its head
//! rules, leave and close, the refusals, and the store being absent or always stale.

use super::*;
use crate::bus::int;
use crate::call::NoForward;
use crate::testkit::{self, Admins, Id, TestBus};
use ciborium::Value;
use plasma_core_proto::registry::{self, Body as RegBody, Entry as RegEntry, sign_entry};
use plasma_core_proto::request::CALL_BCT;
use plasma_core_proto::svc::{RuleBody, SvcTable, Tool};
use plasma_core_store::block_on;
use plasma_core_store::mem::MemSpace;

const BUS: &str = "testbus";
const T0: i64 = 1_800_000_000;

struct Fx {
    bus: TestBus,
    adm: Admins,
    ids: Vec<Id>,
    nonce: u8,
    heads: Vec<(String, [u8; 32])>,
    spaces: MemSpace,
}

fn table() -> SvcTable {
    SvcTable {
        owner: "carol".into(),
        tools: TOOLS
            .iter()
            .map(|(n, _, c)| {
                (
                    (*n).into(),
                    Tool {
                        class: *c,
                        scope_arg: None,
                    },
                )
            })
            .collect(),
        timeout_ms: 30_000,
        max_answer: 1024,
        audit_tool: Some("info".into()),
    }
}

impl Fx {
    /// alice, bob and carol enrolled; the `space` table and the switch on.
    async fn new() -> Fx {
        Fx::with(vec![
            testkit::ident("alice", 1),
            testkit::ident("bob", 2),
            testkit::ident("carol", 3),
        ])
        .await
    }

    async fn with(ids: Vec<Id>) -> Fx {
        let adm = testkit::admins(BUS, T0 - 86_400);
        let refs: Vec<&Id> = ids.iter().collect();
        let bus = testkit::bus_with(BUS, &adm, &refs, T0 - 3600, T0 - 3600).await;
        let spaces = MemSpace::with_ledger(&bus.ledger);
        let mut fx = Fx {
            bus,
            adm,
            ids,
            nonce: 0,
            heads: vec![],
            spaces,
        };
        for (s, b) in [
            ("svc:space", RegBody::Svc(table())),
            ("svc-switch", RegBody::Switch { on: true }),
        ] {
            let r = fx.record(s, b, T0 - 600).await;
            assert!(r.ok, "{s}: {r:?}");
        }
        fx
    }

    async fn record(&mut self, subject: &str, body: RegBody, ts: i64) -> Response {
        let prev = self.heads.iter().find(|(s, _)| s == subject).map(|h| h.1);
        let e = RegEntry {
            op: body.op(),
            subject: subject.into(),
            body,
            prev,
            ts,
            by: vec!["admin0".into(), "admin1".into()],
        };
        let adm = &self.adm;
        let entry = sign_entry(&e, BUS, &[(&adm.a0.sk, adm.a0.kid), (&adm.a1.sk, adm.a1.kid)]).unwrap();
        let hash = registry::entry_hash(&entry);
        self.nonce += 1;
        let req = testkit::request(BUS, &self.ids[0], Args::Admin { entry }, self.nonce, ts);
        let r = self.bus.handle("admin", &req, ts, "t").await;
        if r.ok {
            self.heads.retain(|(s, _)| s != subject);
            self.heads.push((subject.into(), hash));
        }
        r
    }

    fn req(&mut self, who: usize, path: &str, body: &J, squire: Option<&str>, ts: i64) -> Vec<u8> {
        self.nonce += 1;
        let args = Args::Call {
            path: path.into(),
            body: serde_json::to_vec(body).unwrap(),
            bct: CALL_BCT.into(),
            is_async: None,
            squire: squire.map(String::from),
        };
        testkit::request(BUS, &self.ids[who], args, self.nonce, ts)
    }

    async fn call_as(&mut self, who: usize, path: &str, body: J, squire: Option<&str>) -> Response {
        let ts = T0 + i64::from(self.nonce);
        let req = self.req(who, path, &body, squire, ts);
        self.bus
            .handle_spaces("call", &req, ts, "t", &mut NoForward, &mut self.spaces)
            .await
    }

    async fn call(&mut self, who: usize, path: &str, body: J) -> Response {
        self.call_as(who, path, body, None).await
    }

    fn kid(&self) -> String {
        hex::encode(self.bus.ledger_kid)
    }

    fn record_json(&self, parties: J) -> J {
        json!({
            "v": 0,
            "class": "conversation",
            "parties": parties,
            "auditor": {"kid": self.kid(), "witness": "none"},
            "sealed": false,
            "retention": "keep",
        })
    }

    /// alice starts a conversation with bob (read+write) and carol (ask): its name.
    async fn start(&mut self) -> String {
        let rec = self.record_json(json!([
            ["alice", ["read", "write"]],
            ["bob", ["read", "write"]],
            ["carol", ["ask"]]
        ]));
        let r = self.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(status(&r), 200, "{r:?}");
        answer(&r)["space"].as_str().unwrap().to_string()
    }

    async fn entries(&self) -> u64 {
        self.bus.ledger.head().await.unwrap().map_or(0, |(i, _)| i + 1)
    }
}

fn field(r: &Response, key: i128) -> Value {
    let Value::Map(m) = &r.body else { panic!("{r:?}") };
    m.iter()
        .find(|(k, _)| *k == int(key))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| panic!("no key {key} in {r:?}"))
}

/// The status of a served answer; 0 for a refusal of the bus.
fn status(r: &Response) -> i128 {
    if !r.ok {
        return 0;
    }
    match field(r, 1) {
        Value::Integer(i) => i.into(),
        v => panic!("{v:?}"),
    }
}

/// The bus's own refusal code.
fn code(r: &Response) -> String {
    assert!(!r.ok, "{r:?}");
    field(r, 1).as_text().unwrap().to_string()
}

fn answer(r: &Response) -> J {
    let Value::Bytes(b) = field(r, 2) else { panic!("{r:?}") };
    serde_json::from_slice(&b).unwrap()
}

/// A handler refusal: status and code.
fn refused_as(r: &Response) -> (i128, String) {
    (status(r), answer(r)["code"].as_str().unwrap().to_string())
}

fn p(space: &str, tool: &str) -> String {
    format!("/s/svc/space/{space}/{tool}")
}

#[test]
fn the_derived_name_is_32_characters_of_base32() {
    let n = conversation_name(&[0xff; 32]);
    assert_eq!(n.len(), 32);
    assert_eq!(n, format!("c-{}", "7".repeat(30)));
    assert_eq!(conversation_name(&[0; 32]), format!("c-{}", "a".repeat(30)));
    // mixed bits, against RFC 4648 base32 (lower case) of the same bytes, first 30 characters
    let ramp: Hash = std::array::from_fn(|i| i as u8);
    assert_eq!(conversation_name(&ramp), "c-aaaqeayeaudaocajbifqydiob4ibce");
    assert!(plasma_core_proto::path::valid_segment(&n));
}

#[test]
fn retention_names() {
    for ok in ["keep", "keep-head-1", "ttl-30", "ttl-3650"] {
        assert!(valid_retention(ok), "{ok}");
    }
    for bad in ["", "ttl-0", "ttl-07", "ttl-3651", "keep-head-", "forever", "ttl--1"] {
        assert!(!valid_retention(bad), "{bad}");
    }
}

#[test]
fn rights_round_trip() {
    for bits in 1..8u8 {
        assert_eq!(rights_bits(&bits_rights(bits)), bits);
    }
}

#[test]
fn create_then_info_and_mine() {
    block_on(async {
        let mut fx = Fx::new().await;
        let before = fx.entries().await;
        let name = fx.start().await;
        assert_eq!(fx.entries().await, before + 1, "one ledger entry for the create");
        let info = fx.call(0, &p(&name, "info"), json!({})).await;
        let a = answer(&info);
        assert_eq!((a["state"].as_str(), a["seq"].as_u64()), (Some("open"), Some(0)));
        assert_eq!(a["record"]["class"], "conversation");
        // ask-only: the short form
        let a = answer(&fx.call(2, &p(&name, "info"), json!({})).await);
        assert_eq!(a, json!({"exists": true, "class": "conversation", "owner": true}));
        // mine
        let a = answer(&fx.call(1, &p("noscope", "mine"), json!({})).await);
        assert_eq!(a["spaces"][0]["name"], name.as_str());
        assert_eq!(a["spaces"][0]["rights"], json!(["read", "write"]));
        let a = answer(&fx.call(1, &p("noscope", "mine"), json!({"changed_only": true})).await);
        assert_eq!(a["spaces"], json!([]));
    });
}

#[test]
fn a_missing_space_and_a_space_held_nothing_on_answer_alike() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        // carol holds ask only: read is refused
        let held = fx.call(2, &p(&name, "read"), json!({})).await;
        let missing = fx
            .call(2, &p(&format!("c-{}", "b".repeat(30)), "read"), json!({}))
            .await;
        assert_eq!(code(&held), "acl_denied");
        assert_eq!(code(&missing), "acl_denied");
        assert_eq!(field(&held, 2), field(&missing, 2), "same detail");
        assert_eq!(field(&held, 6), field(&missing, 6), "same rule");
    });
}

#[test]
fn append_read_get_list_mark() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let r = fx.call(0, &p(&name, "append"), json!({"body": "hello"})).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let a = answer(&r);
        assert_eq!((a["seq"].as_u64(), a["key"].as_str()), (Some(1), Some("m-1")));
        let v1 = a["version"].as_str().unwrap().to_string();
        let r = fx
            .call(
                1,
                &p(&name, "append"),
                json!({"key": "notes", "body": "{}", "bct": "application/json"}),
            )
            .await;
        assert_eq!(answer(&r)["seq"], 2);
        // read from the cursor (0)
        let a = answer(&fx.call(1, &p(&name, "read"), json!({})).await);
        assert_eq!(a["next"], 2);
        let e = &a["entries"];
        assert_eq!(
            (e[0]["author"].as_str(), e[0]["body"].as_str()),
            (Some("alice"), Some("hello"))
        );
        assert_eq!(e[0]["bct"], "text/plain");
        assert_eq!(e[1]["bct"], "application/json");
        assert_eq!(e[0]["version"], v1.as_str());
        // the stored mid matches the protocol's
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        let log = fx.spaces.log(&id, 0, 8).await.unwrap();
        assert_eq!(log[1].mid, Some(sp::mid(&id, "notes")));
        // the body hash is over the bus salt
        let salt = log[0].body.as_ref().unwrap().salt;
        let h = Header::decode(&log[0].header).unwrap();
        assert_eq!(h.body_hash, Some(sp::body_hash(&salt, b"hello")));
        assert_eq!(h.salt_source, Some(SaltSource::Bus));
        // get and list
        let a = answer(&fx.call(1, &p(&name, "get"), json!({"key": "m-1"})).await);
        assert_eq!(a["body"], "hello");
        let a = answer(&fx.call(1, &p(&name, "get"), json!({"key": "m-1", "version": v1})).await);
        assert_eq!(a["body"], "hello");
        let r = fx.call(1, &p(&name, "get"), json!({"key": "nope"})).await;
        assert_eq!(refused_as(&r), (404, "not_found".into()));
        let a = answer(&fx.call(1, &p(&name, "list"), json!({"max": 1})).await);
        assert_eq!(a["memories"].as_array().unwrap().len(), 1);
        assert!(a["memories"][0].get("body").is_none(), "list carries no body");
        // mark, then changed_only hides it
        let a = answer(&fx.call(1, &p(&name, "mark"), json!({"upto": 2})).await);
        assert_eq!(a["cursor"], 2);
        let a = answer(&fx.call(1, &p("noscope", "mine"), json!({"changed_only": true})).await);
        assert_eq!(a["spaces"], json!([]));
        let a = answer(&fx.call(1, &p(&name, "read"), json!({})).await);
        assert_eq!(a["entries"], json!([]));
        // ask-only may not append
        let r = fx.call(2, &p(&name, "append"), json!({"body": "x"})).await;
        assert_eq!(code(&r), "acl_denied");
    });
}

#[test]
fn a_get_by_a_version_of_another_key_is_not_found() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let v = answer(&fx.call(0, &p(&name, "append"), json!({"key": "a", "body": "1"})).await)["version"].clone();
        fx.call(0, &p(&name, "append"), json!({"key": "b", "body": "2"})).await;
        let r = fx.call(0, &p(&name, "get"), json!({"key": "b", "version": v})).await;
        assert_eq!(refused_as(&r), (404, "not_found".into()));
    });
}

#[test]
fn a_put_on_a_moved_key_is_a_conflict() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let v1 = answer(&fx.call(0, &p(&name, "append"), json!({"key": "k", "body": "1"})).await)["version"].clone();
        let r = fx
            .call(1, &p(&name, "append"), json!({"key": "k", "body": "2", "prev": v1}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let before = fx.entries().await;
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "k", "body": "3", "prev": v1}))
            .await;
        let (s, c) = refused_as(&r);
        assert_eq!((s, c.as_str()), (409, "conflict"));
        assert!(answer(&r)["detail"].as_str().unwrap().starts_with("head "));
        // the refusal is ledgered, the write is not
        assert_eq!(fx.entries().await, before + 1);
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.head(&id).await.unwrap().unwrap().seq, 2);
    });
}

#[test]
fn close_leave_and_a_second_leave() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let r = fx.call(0, &p(&name, "append"), json!({"kind": "close"})).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let r = fx.call(1, &p(&name, "append"), json!({"body": "late"})).await;
        assert_eq!(refused_as(&r), (409, "closed".into()));
        let a = answer(&fx.call(1, &p(&name, "info"), json!({})).await);
        assert_eq!(a["state"], "closed");
        // leave works on a closed conversation
        let r = fx.call(1, &p(&name, "leave"), json!({})).await;
        assert_eq!((status(&r), answer(&r)), (200, json!({})), "{r:?}");
        let before = fx.entries().await;
        let r = fx.call(1, &p(&name, "leave"), json!({})).await;
        assert_eq!(
            (status(&r), answer(&r)),
            (200, json!({})),
            "the second leave answers like the first"
        );
        assert_eq!(fx.entries().await, before, "and writes nothing");
        let r = fx.call(1, &p(&name, "read"), json!({})).await;
        assert_eq!(code(&r), "acl_denied", "a leaver reads nothing");
    });
}

#[test]
fn bad_records_and_bad_args_write_nothing() {
    block_on(async {
        let mut fx = Fx::new().await;
        let good = fx.record_json(json!([["alice", ["read", "write"]]]));
        let mut cases = vec![];
        for (k, v) in [
            ("v", json!(1)),
            ("class", json!("project")),
            ("name", json!("x")),
            ("sealed", json!(true)),
            ("retention", json!("forever")),
            ("auditor", json!({"kid": "00", "witness": "none"})),
            ("extra", json!(1)),
            ("parties", json!([["bob", ["read", "write"]]])),
            ("parties", json!([["alice", ["write"]]])),
            ("parties", json!([["alice", ["read", "write"]], ["dave", ["read"]]])),
            ("parties", json!([["alice", ["read", "write"]], ["role:ops", ["read"]]])),
            ("parties", json!([["alice", ["read", "write"]], ["alice", ["read"]]])),
            ("parties", json!([["alice", ["read", "read", "write"]]])),
            ("parties", json!([])),
        ] {
            let mut r = good.clone();
            r[k] = v;
            cases.push(r);
        }
        let space_rows = fx.spaces.mine("alice").await.unwrap().len();
        for rec in cases {
            let r = fx.call(0, "/s/svc/space/noscope/create", rec.clone()).await;
            assert_eq!(refused_as(&r), (400, "bad_record".into()), "{rec}");
        }
        assert_eq!(fx.spaces.mine("alice").await.unwrap().len(), space_rows);
        // not an object
        let r = fx.call(0, "/s/svc/space/noscope/create", json!([1])).await;
        assert_eq!(refused_as(&r), (400, "bad_args".into()));
        let name = fx.start().await;
        for args in [
            json!({"kind": "ask", "body": "x"}),
            json!({"key": "ask-1", "body": "x"}),
            json!({"key": "Bad Key", "body": "x"}),
            json!({"kind": "tombstone"}),
            json!({"kind": "close", "key": "k"}),
            json!({}),
            json!({"body": "x", "sig": "00"}),
            json!({"body": "x", "prev": "zz"}),
        ] {
            let r = fx.call(0, &p(&name, "append"), args.clone()).await;
            assert_eq!(refused_as(&r), (400, "bad_args".into()), "{args}");
        }
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.head(&id).await.unwrap().unwrap().seq, 0);
    });
}

#[test]
fn the_order_of_checks() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let r = fx.call(0, &p(&name, "nosuch"), json!({})).await;
        assert_eq!(code(&r), "tool_not_listed");
        let r = fx.call(0, &p("noscope", "read"), json!({})).await;
        assert_eq!(code(&r), "scope_mismatch");
        let r = fx.call(0, &p(&name, "create"), json!({})).await;
        assert_eq!(code(&r), "scope_mismatch");
        // a deny rule on the path wins over the record (§6 R5)
        let deny = RegBody::Rule(RuleBody {
            effect: Effect::Deny,
            who: vec!["bob".into()],
            path: "/s/svc/space/**".into(),
            classes: vec![Class::Read, Class::Write],
        });
        let r = fx.record("rule:no-bob", deny, T0 - 300).await;
        assert!(r.ok, "{r:?}");
        let r = fx.call(1, &p(&name, "read"), json!({})).await;
        assert_eq!(code(&r), "policy_denied");
        let r = fx.call(1, &p("noscope", "mine"), json!({})).await;
        assert_eq!(code(&r), "policy_denied");
    });
}

#[test]
fn mark_and_leave_are_refused_under_a_squire() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let r = fx
            .call_as(1, &p(&name, "mark"), json!({"upto": 0}), Some("helper"))
            .await;
        assert_eq!(refused_as(&r), (403, "squire".into()));
        let r = fx.call_as(1, &p(&name, "leave"), json!({}), Some("helper")).await;
        assert_eq!(refused_as(&r), (403, "squire".into()));
        // an append under a squire names it
        let r = fx
            .call_as(1, &p(&name, "append"), json!({"body": "x"}), Some("helper"))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let a = answer(&fx.call(1, &p(&name, "read"), json!({})).await);
        assert_eq!(a["entries"][0]["squire"], "helper");
    });
}

#[test]
fn without_a_space_store_the_call_is_store_unavailable() {
    block_on(async {
        let mut fx = Fx::new().await;
        let rec = fx.record_json(json!([["alice", ["read", "write"]]]));
        let ts = T0 + 1;
        let req = fx.req(0, "/s/svc/space/noscope/create", &rec, None, ts);
        let r = fx.bus.handle_with("call", &req, ts, "t", &mut NoForward).await;
        assert_eq!(code(&r), "store_unavailable", "{r:?}");
        let req = fx.req(0, "/s/svc/space/c-aaaa/read", &json!({}), None, ts);
        let r = fx.bus.handle_with("call", &req, ts, "t", &mut NoForward).await;
        assert_eq!(code(&r), "store_unavailable", "{r:?}");
    });
}

/// A store whose write always finds the head moved.
struct Stale(MemSpace);

impl SpaceStore for Stale {
    async fn create(&mut self, c: SpaceCreate) -> Result<SpaceOutcome, StoreError> {
        self.0.create(c).await
    }
    async fn write(&mut self, _: SpaceWrite) -> Result<SpaceOutcome, StoreError> {
        Ok(SpaceOutcome::Stale)
    }
    async fn space(&self, id: &Hash) -> Result<Option<SpaceRow>, StoreError> {
        self.0.space(id).await
    }
    async fn space_by_name(&self, n: &str) -> Result<Option<SpaceRow>, StoreError> {
        self.0.space_by_name(n).await
    }
    async fn audit_seed(&self, id: &Hash) -> Result<Option<Vec<u8>>, StoreError> {
        self.0.audit_seed(id).await
    }
    async fn parties(&self, id: &Hash) -> Result<Vec<Party>, StoreError> {
        self.0.parties(id).await
    }
    async fn mine(&self, w: &str) -> Result<Vec<(Hash, u8)>, StoreError> {
        self.0.mine(w).await
    }
    async fn head(&self, id: &Hash) -> Result<Option<SpaceHead>, StoreError> {
        self.0.head(id).await
    }
    async fn memory(&self, id: &Hash, k: &str) -> Result<Option<MemoryHead>, StoreError> {
        self.0.memory(id, k).await
    }
    async fn log(&self, id: &Hash, a: u64, m: u32) -> Result<Vec<SpaceEntry>, StoreError> {
        self.0.log(id, a, m).await
    }
    async fn version(&self, id: &Hash, v: &Hash) -> Result<Option<SpaceEntry>, StoreError> {
        self.0.version(id, v).await
    }
    async fn list(&self, id: &Hash, a: Option<&str>, m: u32) -> Result<Vec<SpaceEntry>, StoreError> {
        self.0.list(id, a, m).await
    }
    async fn cursor(&self, id: &Hash, r: &str) -> Result<u64, StoreError> {
        self.0.cursor(id, r).await
    }
    async fn mark(&mut self, id: &Hash, r: &str, u: u64) -> Result<u64, StoreError> {
        self.0.mark(id, r, u).await
    }
    async fn changed(&self, w: &str, m: u8) -> Result<u64, StoreError> {
        self.0.changed(w, m).await
    }
    async fn open_topic(&mut self, r: SpaceRow, n: u8) -> Result<SpaceOutcome, StoreError> {
        self.0.open_topic(r, n).await
    }
    async fn changed_in(&self, id: &Hash, w: &str) -> Result<bool, StoreError> {
        self.0.changed_in(id, w).await
    }
}

#[test]
fn a_head_that_keeps_moving_is_busy_and_writes_nothing() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let mut stale = Stale(std::mem::replace(&mut fx.spaces, MemSpace::with_ledger(&fx.bus.ledger)));
        let before = fx.entries().await;
        let ts = T0 + 50;
        let req = fx.req(0, &p(&name, "append"), &json!({"body": "x"}), None, ts);
        let r = fx
            .bus
            .handle_spaces("call", &req, ts, "t", &mut NoForward, &mut stale)
            .await;
        assert_eq!(refused_as(&r), (409, "busy".into()));
        assert_eq!(fx.entries().await, before + 1, "only the refusal");
        let id = stale.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(stale.head(&id).await.unwrap().unwrap().seq, 0);
    });
}

/// The space-kind entry at ledger index `i`, read as every reader reads it.
async fn space_entry(fx: &Fx, i: u64) -> lsp::SpaceEntry {
    let (_, _, b) = fx.bus.ledger.range(i, i + 1).await.unwrap().remove(0);
    match ledger::read(&b, &fx.bus.ledger_key.verifying_key(), &fx.bus.cfg.bus_id).unwrap() {
        ledger::Read::Space(e) => *e,
        other => panic!("not a space entry: {other:?}"),
    }
}

#[test]
fn a_write_entry_is_a_version_entry_of_19_fields() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        fx.call(0, &p(&name, "append"), json!({"body": "x"})).await;
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let e = space_entry(&fx, i).await;
        let row = fx.spaces.space_by_name(&name).await.unwrap().unwrap();
        assert_eq!((e.outcome.as_str(), e.actor.as_str()), ("ok", fx.ids[0].name));
        assert_eq!(e.labels, ["id-sig", "attested"]);
        let lsp::Body::Version(v) = e.body else { panic!("{e:?}") };
        let rec: J = serde_json::from_slice(&row.record).unwrap();
        assert_eq!(v.space, row.id);
        assert_eq!(v.mid, Some(sp::mid(&row.id, "m-1")));
        assert_eq!(
            (v.seq, v.op, v.blen, v.salt),
            (1, Kind::Put, Some(1), Some(SaltSource::Bus))
        );
        assert_eq!(v.class, rec["retention"].as_str().unwrap());
        assert_eq!((v.prev, v.answers), (None, None));
        let got = fx.call(0, &p(&name, "get"), json!({"key": "m-1"})).await;
        assert_eq!(
            hex::encode(v.version),
            answer(&got)["version"].as_str().unwrap(),
            "{got:?}"
        );
    });
}

/// erratum 9: a create writes `space_create` in place of a `call` entry. Key 1 is the space id
/// (the request hash), key 2 the decoded record, key 3 null; the caller is field 6, and the
/// space row and the answer name the entry's index.
#[test]
fn a_create_writes_a_space_create_entry_the_space_row_names() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let e = space_entry(&fx, i).await;
        let row = fx.spaces.space_by_name(&name).await.unwrap().unwrap();
        assert_eq!(row.ledger, i, "the space row's index names the entry");
        assert_eq!((e.outcome.as_str(), e.actor.as_str()), ("ok", fx.ids[0].name));
        assert_eq!(e.labels, ["id-sig", "attested"]);
        let lsp::Body::SpaceCreate(c) = e.body else {
            panic!("{e:?}")
        };
        assert_eq!((c.space, c.entry), (row.id, None));
        let t = |s: &str| Value::Text(s.into());
        let rights = |r: &[&str]| Value::Array(r.iter().map(|x| t(x)).collect());
        let want = lsp::SpaceCreate::record_of(&Value::Map(vec![
            (t("v"), Value::Integer(0.into())),
            (t("class"), t("conversation")),
            (
                t("parties"),
                Value::Array(vec![
                    Value::Array(vec![t("alice"), rights(&["read", "write"])]),
                    Value::Array(vec![t("bob"), rights(&["read", "write"])]),
                    Value::Array(vec![t("carol"), rights(&["ask"])]),
                ]),
            ),
            (
                t("auditor"),
                Value::Map(vec![(t("kid"), t(&fx.kid())), (t("witness"), t("none"))]),
            ),
            (t("sealed"), Value::Bool(false)),
            (t("retention"), t("keep")),
        ]))
        .unwrap();
        assert_eq!(c.record, want);
    });
}

/// A sealed create's key 2 never holds the wrapped seed; its hash stays.
#[test]
fn a_sealed_create_entry_holds_no_audit_seed() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        fx.start_sealed().await;
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let lsp::Body::SpaceCreate(c) = space_entry(&fx, i).await.body else {
            panic!()
        };
        let Value::Map(m) = &c.record else { panic!() };
        let has = |k: &str| m.iter().any(|(n, _)| *n == Value::Text(k.into()));
        assert!(!has("audit_seed"));
        assert!(has("audit_seed_hash") && has("audit_pk") && has("audit_master"));
    });
}

/// A refused create stays a folded `call` entry: no `space_create`, no space.
#[test]
fn a_refused_create_writes_no_space_create_entry() {
    block_on(async {
        let mut fx = Fx::new().await;
        let n0 = fx.entries().await;
        let mut rec = fx.record_json(json!([["alice", ["read", "write"]]]));
        rec["v"] = json!(1);
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(refused_as(&r), (400, "bad_record".into()), "{r:?}");
        assert_eq!(fx.entries().await, n0 + 1, "one entry: the refusal");
        assert!(space_entries_from(&fx, n0).await.is_empty());
    });
}

#[test]
fn a_leave_entry_names_the_rights_held_and_the_last_writer() {
    block_on(async {
        let mut fx = Fx::new().await;
        let rec = fx.record_json(json!([["alice", ["read", "write"]], ["bob", ["ask", "read"]]]));
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        let name = answer(&r)["space"].as_str().unwrap().to_string();
        for (who, rights, ownerless) in [(1, vec!["ask", "read"], false), (0, vec!["read", "write"], true)] {
            let r = fx.call(who, &p(&name, "leave"), json!({})).await;
            assert_eq!(status(&r), 200, "{r:?}");
            let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
            let lsp::Body::Leave(l) = space_entry(&fx, i).await.body else {
                panic!()
            };
            assert_eq!(
                (l.rights, l.ownerless),
                (rights.iter().map(|r| r.to_string()).collect(), ownerless)
            );
        }
    });
}

#[test]
fn leave_and_close_name_the_main_log_head_and_a_stale_one_is_conflict() {
    // draft 16 (the lead's ruling): prev = the main log's head; draft 17 §5.5: leave key 6
    block_on(async {
        let mut fx = Fx::new().await;
        let rec = fx.record_json(json!([["alice", ["read", "write"]], ["bob", ["read", "write"]]]));
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        let name = answer(&r)["space"].as_str().unwrap().to_string();
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        // a stale prev writes nothing and names the head: before any entry, the space id
        let before = fx.entries().await;
        let r = fx
            .call(1, &p(&name, "leave"), json!({"prev": hex::encode([7; 32])}))
            .await;
        assert_eq!(refused_as(&r), (409, "conflict".into()), "{r:?}");
        assert_eq!(answer(&r)["detail"], format!("head {}", hex::encode(id)));
        assert_eq!(fx.entries().await, before + 1, "only the folded refusal");
        let r = fx.call(0, &p(&name, "append"), json!({"body": "one"})).await;
        let v1 = answer(&r)["version"].as_str().unwrap().to_string();
        // with no prev the bus names the head itself
        let r = fx.call(1, &p(&name, "leave"), json!({})).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let lsp::Body::Leave(l) = space_entry(&fx, i).await.body else {
            panic!()
        };
        assert_eq!(
            hex::encode(l.prev),
            v1,
            "the leave names the head it was checked against"
        );
        let head = l.version;
        // a close on the old head is conflict; on the head it lands and names it
        let r = fx
            .call(0, &p(&name, "append"), json!({"kind": "close", "prev": v1}))
            .await;
        assert_eq!(refused_as(&r), (409, "conflict".into()), "{r:?}");
        let r = fx
            .call(
                0,
                &p(&name, "append"),
                json!({"kind": "close", "prev": hex::encode(head)}),
            )
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let lsp::Body::Version(v) = space_entry(&fx, i).await.body else {
            panic!()
        };
        assert_eq!((v.op, v.prev, v.restores), (Kind::Close, Some(head), None));
        // the first entry of a space names the space id
        let rec = fx.record_json(json!([["alice", ["read", "write"]]]));
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        let name = answer(&r)["space"].as_str().unwrap().to_string();
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        let r = fx.call(0, &p(&name, "leave"), json!({})).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let lsp::Body::Leave(l) = space_entry(&fx, i).await.body else {
            panic!()
        };
        assert_eq!(l.prev, id);
    });
}

// --- F-177 (security's ruling, bus 4404): the salt is a MAC under a key of its own, and every
// space body hash in the ledger is salted. Draft 17: the creation record carries none (field 12 null).

#[test]
fn the_salt_is_hmac_under_a_key_derived_from_the_ledger_seed() {
    block_on(async {
        let fx = Fx::new().await;
        let seed = fx.bus.ledger_key.to_bytes();
        let k = plasma_core_crypto::hash::hmac_sha256(&seed, SALT_KEY_LABEL);
        let h = [7u8; 32];
        let mut m = SALT_DOMAIN.to_vec();
        m.push(0);
        m.extend_from_slice(&h);
        assert_eq!(fx.bus.bus_salt(&h), plasma_core_crypto::hash::hmac_sha256(&k, &m));
        assert_eq!(fx.bus.bus_salt(&h), fx.bus.bus_salt(&h), "deterministic per request");
        assert_ne!(fx.bus.bus_salt(&h), fx.bus.bus_salt(&[8; 32]));
        assert_ne!(k, seed, "the salt key is not the seed");
    });
}

#[test]
fn the_create_entry_has_no_body_hash() {
    // draft 17 §5.5 (architect's ruling): field 12 of the creation's entry is null. Since
    // erratum 9 the entry is `space_create`, a space kind, whose fields 7..18 are null by
    // construction: decoding it as one is the check (a non-null field 12 does not decode).
    block_on(async {
        let mut fx = Fx::new().await;
        let rec = fx.record_json(json!([["alice", ["read", "write"]]]));
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let (i, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let e = space_entry(&fx, i).await;
        assert!(matches!(e.body, lsp::Body::SpaceCreate(_)), "{e:?}");
    });
}

#[test]
fn no_space_entry_hash_is_the_plain_hash_of_its_body() {
    block_on(async {
        let mut fx = Fx::new().await;
        let before = fx.entries().await;
        let rec = fx.record_json(json!([["alice", ["read", "write"]], ["bob", ["read", "write"]]]));
        let mut bodies = vec![serde_json::to_vec(&rec).unwrap()];
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        let name = answer(&r)["space"].as_str().unwrap().to_string();
        for (who, b) in [(0, "one"), (1, "two"), (0, "three")] {
            let r = fx.call(who, &p(&name, "append"), json!({"body": b})).await;
            assert_eq!(status(&r), 200, "{r:?}");
            bodies.push(b.as_bytes().to_vec());
        }
        let plain: Vec<[u8; 32]> = bodies.iter().map(|b| plasma_core_crypto::sha256(b)).collect();
        let after = fx.entries().await;
        let mut hashed = 0;
        for (_, _, b) in fx.bus.ledger.range(before, after).await.unwrap() {
            // no plain hash anywhere in the signed bytes, whatever the kind
            assert!(
                !plain.iter().any(|h| b.windows(32).any(|w| w == h)),
                "a plain body hash in the ledger"
            );
            if let Ok((_, e)) = ledger::parse(&b)
                && e.bh.is_some()
            {
                hashed += 1;
            }
        }
        // a version entry has no body hash (§7.3: `version` covers it), and neither has the
        // creation (draft 17 §5.5)
        assert_eq!(hashed, 0, "no space entry carries a body hash");
    });
}

#[test]
fn a_write_that_landed_sent_again_is_nonce_reused_before_the_handler() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        let ts = T0 + 70;
        let req = fx.req(1, &p(&name, "append"), &json!({"body": "once"}), None, ts);
        let r = fx
            .bus
            .handle_spaces("call", &req, ts, "t", &mut NoForward, &mut fx.spaces)
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let r = fx
            .bus
            .handle_spaces("call", &req, ts + 1, "t", &mut NoForward, &mut fx.spaces)
            .await;
        assert_eq!(code(&r), "nonce_reused", "{r:?}");
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.head(&id).await.unwrap().unwrap().seq, 1, "written once");
    });
}

impl Fx {
    /// `inbox_summary` as `who`; the bus's answer map. With `spaces` false, a bus without a space
    /// store answers it.
    async fn summary(&mut self, who: usize, spaces: bool) -> Response {
        self.nonce += 1;
        let ts = T0 + i64::from(self.nonce);
        let req = testkit::request(BUS, &self.ids[who], Args::InboxSummary, self.nonce, ts);
        let r = if spaces {
            self.bus
                .handle_spaces("inbox_summary", &req, ts, "t", &mut NoForward, &mut self.spaces)
                .await
        } else {
            self.bus.handle("inbox_summary", &req, ts, "t").await
        };
        assert!(r.ok, "{r:?}");
        r
    }

    async fn changed(&mut self, who: usize) -> Value {
        field(&self.summary(who, true).await, 4)
    }
}

#[test]
fn the_summary_counts_the_spaces_someone_else_wrote_past_the_cursor() {
    block_on(async {
        let mut fx = Fx::new().await;
        let name = fx.start().await;
        // the create writes no log entry: an empty space is no news to anyone
        assert_eq!(fx.changed(0).await, int(0));
        assert_eq!(fx.changed(1).await, int(0));
        let r = fx.call(0, &p(&name, "append"), json!({"body": "hello"})).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let s = fx.summary(1, true).await;
        assert_eq!((field(&s, 4), field(&s, 5), field(&s, 6)), (int(1), int(0), int(0)));
        // the author's own write is no news; carol holds ask, not read
        assert_eq!(fx.changed(0).await, int(0));
        assert_eq!(fx.changed(2).await, int(0));
        // a notice: none space never counts
        let mut rec = fx.record_json(json!([["alice", ["read", "write"]], ["bob", ["read"]]]));
        rec["notice"] = json!("none");
        rec["nonce"] = json!("quiet");
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(status(&r), 200, "{r:?}");
        let quiet = answer(&r)["space"].as_str().unwrap().to_string();
        let r = fx.call(0, &p(&quiet, "append"), json!({"body": "x"})).await;
        assert_eq!(status(&r), 200, "{r:?}");
        assert_eq!(fx.changed(1).await, int(1));
        // bob marks the head: nothing left
        let a = answer(&fx.call(1, &p(&name, "mark"), json!({"upto": 1})).await);
        assert_eq!(a["cursor"], 1);
        assert_eq!(fx.changed(1).await, int(0));
        // without a space store the answer is the three inbox keys, as before
        let r = fx.summary(1, false).await;
        let Value::Map(m) = &r.body else { panic!("{r:?}") };
        assert_eq!(m.len(), 3, "{r:?}");
    });
}

// --- K2: the registry-made topic (stage 1 space A), rights by role resolved at call time ---

fn group(members: &[&str]) -> RegBody {
    RegBody::Group(plasma_core_proto::svc::GroupBody {
        members: members.iter().map(|m| m.to_string()).collect(),
        mode: plasma_core_proto::svc::GroupMode::Broadcast,
    })
}

impl Fx {
    /// Space A of stage 1: `group:qa` read+write, `group:agents` read+ask, notice `parties`.
    fn topic(&self, name: &str) -> SpaceRecord {
        SpaceRecord {
            class: TOPIC.into(),
            name: name.into(),
            parties: vec![
                ("group:qa".into(), vec!["read".into(), "write".into()]),
                ("group:agents".into(), vec!["read".into(), "ask".into()]),
            ],
            auditor_kid: self.kid(),
            auditor_witness: TOPIC_WITNESS.into(),
            sealed: false,
            retention: "keep".into(),
            indexer: None,
            notice: "parties".into(),
            nonce: Some("n1".into()),
            time: Some(T0 - 300),
        }
    }

    /// alice in `qa` and `agents`, bob in `agents`, carol in nothing; then topic `qa`.
    async fn with_topic() -> Fx {
        let mut fx = Fx::new().await;
        for (s, b) in [
            ("group:qa", group(&["alice"])),
            ("group:agents", group(&["alice", "bob"])),
        ] {
            let r = fx.record(s, b, T0 - 500).await;
            assert!(r.ok, "{s}: {r:?}");
        }
        let t = fx.topic("qa");
        let r = fx.record("space:qa", RegBody::Space(t), T0 - 400).await;
        assert!(r.ok, "{r:?}");
        fx
    }
}

/// The bus's refusal detail of a registry write.
fn detail(r: &Response) -> String {
    assert!(!r.ok, "{r:?}");
    field(r, 2).as_text().unwrap().to_string()
}

#[test]
fn a_role_member_sees_the_topic_change_and_a_removed_member_does_not() {
    block_on(async {
        let mut fx = Fx::with_topic().await;
        // nothing written yet: no news, and the topic is opened lazily on first use
        assert_eq!(fx.changed(1).await, int(0));
        let r = fx
            .call(0, &p("qa", "append"), json!({"key": "k1", "body": "hello"}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        // bob reads through `agents`; alice wrote it, so it is no news to her
        assert_eq!(fx.changed(1).await, int(1));
        assert_eq!(fx.changed(0).await, int(0));
        let a = answer(&fx.call(1, &p("qa", "read"), json!({})).await);
        assert_eq!(a["entries"].as_array().unwrap().len(), 1, "{a}");
        // `mine` lists the topic for bob by the role, read and ask
        let m = answer(&fx.call(1, "/s/svc/space/noscope/mine", json!({})).await);
        assert_eq!(m["spaces"][0]["name"], "qa", "{m}");
        assert_eq!(m["spaces"][0]["class"], "topic", "{m}");
        assert_eq!(m["spaces"][0]["seq"], 1, "{m}");
        let a = answer(&fx.call(1, &p("qa", "mark"), json!({"upto": 1})).await);
        assert_eq!(a["cursor"], 1);
        assert_eq!(fx.changed(1).await, int(0));
        // `agents` holds no write
        let r = fx.call(1, &p("qa", "append"), json!({"key": "k2", "body": "no"})).await;
        assert_eq!(code(&r), "acl_denied", "{r:?}");
        // a new write is news again; then bob leaves the role and it is not
        let r = fx
            .call(0, &p("qa", "append"), json!({"key": "k3", "body": "again"}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        assert_eq!(fx.changed(1).await, int(1));
        let r = fx.record("group:agents", group(&["alice"]), T0 - 200).await;
        assert!(r.ok, "{r:?}");
        assert_eq!(fx.changed(1).await, int(0));
        let r = fx.call(1, &p("qa", "read"), json!({})).await;
        assert_eq!(code(&r), "acl_denied", "{r:?}");
        let m = answer(&fx.call(1, "/s/svc/space/noscope/mine", json!({})).await);
        assert_eq!(m["spaces"], json!([]), "{m}");
    });
}

#[test]
fn the_refused_reader_on_a_topic_answers_as_a_missing_space() {
    block_on(async {
        let mut fx = Fx::with_topic().await;
        let before = fx.entries().await;
        for tool in ["read", "info"] {
            let held = fx.call(2, &p("qa", tool), json!({})).await;
            let missing = fx.call(2, &p("nope", tool), json!({})).await;
            assert_eq!(code(&held), "acl_denied", "{tool}");
            assert_eq!(code(&missing), "acl_denied", "{tool}");
            assert_eq!(field(&held, 2), field(&missing, 2), "{tool}: same detail");
            assert_eq!(field(&held, 6), field(&missing, 6), "{tool}: same rule");
        }
        // every refusal is ledgered
        assert_eq!(fx.entries().await, before + 4);
        // alice reads the record through `qa`, and the topic is open (a live writer by role)
        let a = answer(&fx.call(0, &p("qa", "info"), json!({})).await);
        assert_eq!(a["class"], "topic", "{a}");
        assert_eq!(a["state"], "open", "{a}");
        assert_eq!(a["record"]["notice"], "parties", "{a}");
        assert_eq!(a["record"]["parties"][0][0], "group:qa", "{a}");
    });
}

#[test]
fn a_topic_cannot_be_made_by_create() {
    block_on(async {
        let mut fx = Fx::with_topic().await;
        let mut rec = fx.record_json(json!([["alice", ["read", "write"]]]));
        rec["class"] = json!("topic");
        rec["name"] = json!("qa2");
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(refused_as(&r).1, "bad_record", "{r:?}");
    });
}

#[test]
fn the_registry_refuses_a_bad_topic_record() {
    block_on(async {
        let mut fx = Fx::with_topic().await;
        fx.bus.cfg.auditors = vec!["carol".into()];
        let base = fx.topic("qb");
        let mut cases: Vec<(&str, SpaceRecord)> = vec![];
        let mut r = base.clone();
        r.auditor_kid = "00".repeat(16);
        cases.push(("pinned ledger kid", r));
        let mut r = base.clone();
        r.auditor_witness = "required".into();
        cases.push(("witness setting", r));
        let mut r = base.clone();
        r.parties.push(("group:ghosts".into(), vec!["read".into()]));
        cases.push(("no live record defines", r));
        let mut r = base.clone();
        r.parties.push(("dave".into(), vec!["read".into()]));
        cases.push(("not enrolled", r));
        let mut r = base.clone();
        r.parties.push(("carol".into(), vec!["read".into()]));
        cases.push(("auditor identity", r));
        let mut r = base.clone();
        r.indexer = Some("bob".into());
        cases.push(("indexer", r));
        let mut r = base.clone();
        r.class = "queue".into();
        cases.push(("class topic only", r));
        for (want, rec) in cases {
            let r = fx.record("space:qb", RegBody::Space(rec), T0 - 100).await;
            assert!(detail(&r).contains(want), "{want}: {r:?}");
        }
        // sealed is refused by the record's own rules, before an entry can even be signed
        let mut r = base.clone();
        r.sealed = true;
        assert_eq!(r.invalid_field("qb"), Some("sealed"));
        // a role a live space names cannot be retired
        let r = fx.record("group:qa", group(&[]), T0 - 100).await;
        assert!(detail(&r).contains("a live space names it"), "{r:?}");
        // nothing was made
        let m = answer(&fx.call(0, "/s/svc/space/noscope/mine", json!({})).await);
        assert_eq!(m["spaces"].as_array().unwrap().len(), 1, "{m}");
    });
}

// ---- K3: versions end to end on the topic (stage 1 §4 step 2, gate P2) ----------------------

/// One step's ledger entry: the `version` body of field 19, at the index the answer named.
async fn version_at(fx: &Fx, r: &Response) -> (u64, lsp::Version) {
    let a = answer(r);
    let i = a["ledger"].as_u64().unwrap_or_else(|| panic!("{a}"));
    let e = space_entry(fx, i).await;
    assert_eq!((e.outcome.as_str(), e.actor.as_str()), ("ok", fx.ids[0].name));
    let lsp::Body::Version(v) = e.body else { panic!("{e:?}") };
    assert_eq!(hex::encode(v.version), a["version"].as_str().unwrap());
    (i, v)
}

fn h(a: &J) -> Hash {
    let mut out = [0u8; 32];
    hex::decode_to_slice(a.as_str().unwrap(), &mut out).unwrap();
    out
}

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/space/versions.json");

#[test]
fn versions_end_to_end_on_the_topic() {
    block_on(async {
        let mut fx = Fx::with_topic().await;
        let ap = p("qa", "append");
        let key = "s1-probe";
        // 1. put (v1)
        let r = fx.call(0, &ap, json!({"key": key, "body": "one"})).await;
        let (i1, v) = version_at(&fx, &r).await;
        let row = fx.spaces.space_by_name("qa").await.unwrap().unwrap();
        let v1 = v.version;
        assert_eq!((v.space, v.mid, v.seq), (row.id, Some(sp::mid(&row.id, key)), 1));
        assert_eq!((v.op, v.prev, v.blen, v.restores), (Kind::Put, None, Some(3), None));
        assert_eq!(
            (v.class.as_str(), v.salt, v.answers),
            ("keep", Some(SaltSource::Bus), None)
        );
        // 2. put (v2, prev = v1)
        let r = fx
            .call(0, &ap, json!({"key": key, "body": "two", "prev": hex::encode(v1)}))
            .await;
        let (i2, v) = version_at(&fx, &r).await;
        let v2 = v.version;
        assert_eq!(
            (v.op, v.seq, v.prev, v.blen, v.restores),
            (Kind::Put, 2, Some(v1), Some(3), None)
        );
        // 3. tombstone (prev = v2): no body, no salt
        let r = fx
            .call(
                0,
                &ap,
                json!({"key": key, "kind": "tombstone", "prev": hex::encode(v2)}),
            )
            .await;
        let (i3, v) = version_at(&fx, &r).await;
        let v3 = v.version;
        assert_eq!(
            (v.op, v.seq, v.prev, v.blen, v.salt),
            (Kind::Tombstone, 3, Some(v2), None, None)
        );
        let got = fx.call(0, &p("qa", "get"), json!({"key": key})).await;
        assert_eq!(answer(&got)["kind"], "tombstone", "{got:?}");

        // the refused restores, each writing nothing: the space's head stays at 3
        let other = fx.call(0, &ap, json!({"key": "s1-other", "body": "two"})).await;
        let v_other = h(&answer(&other)["version"]);
        let at = fx.spaces.head(&row.id).await.unwrap().unwrap().seq;
        let restore = |restores: Hash, body: &str, prev: Hash| {
            json!({"key": key, "kind": "restore", "restores": hex::encode(restores),
                   "body": body, "prev": hex::encode(prev)})
        };
        let missing = fx.call(0, &ap, restore([7; 32], "two", v3)).await;
        let of_other_key = fx.call(0, &ap, restore(v_other, "two", v3)).await;
        assert_eq!(refused_as(&missing), (404, "not_found".into()));
        assert_eq!(
            (field(&of_other_key, 1), field(&of_other_key, 2)),
            (field(&missing, 1), field(&missing, 2)),
            "a version of another key answers as a missing one, byte for byte"
        );
        for (args, want) in [
            (restore(v3, "", v3), "bad_args"),    // a tombstone has no content
            (restore(v2, "one", v3), "bad_args"), // not v2's content
            (restore(v1, "two", v3), "bad_args"), // v2's content, but v1 named
            (restore(v2, "two", v2), "conflict"), // prev is not the head
            (
                json!({"key": key, "kind": "restore", "restores": hex::encode(v2), "body": "two",
                       "bct": "text/x-other", "prev": hex::encode(v3)}),
                "bad_args",
            ),
            (
                json!({"key": key, "kind": "restore", "body": "two", "prev": hex::encode(v3)}),
                "bad_args",
            ),
            (
                json!({"key": key, "body": "two", "restores": hex::encode(v2), "prev": hex::encode(v3)}),
                "bad_args",
            ),
            (
                json!({"key": key, "kind": "tombstone", "restores": hex::encode(v2), "prev": hex::encode(v3)}),
                "bad_args",
            ),
        ] {
            let r = fx.call(0, &ap, args.clone()).await;
            assert!(status(&r) != 200, "{args} was served: {}", answer(&r));
            assert_eq!(refused_as(&r).1, want, "{args}: {r:?}");
        }
        let now = fx.spaces.head(&row.id).await.unwrap().unwrap().seq;
        assert_eq!(now, at, "a refused restore wrote nothing");
        let got = fx.call(0, &p("qa", "get"), json!({"key": key})).await;
        assert_eq!(answer(&got)["kind"], "tombstone");

        // 4. restore naming v2 (prev = the tombstone)
        let r = fx.call(0, &ap, restore(v2, "two", v3)).await;
        let (i4, v) = version_at(&fx, &r).await;
        let v4 = v.version;
        assert_eq!(
            (v.op, v.seq, v.prev, v.blen, v.restores, v.salt),
            (Kind::Restore, 5, Some(v3), Some(3), Some(v2), Some(SaltSource::Bus))
        );
        assert_ne!(v.version, v2, "a restore is a new version, not the old one");
        let got = answer(&fx.call(0, &p("qa", "get"), json!({"key": key})).await);
        assert_eq!(
            (
                got["kind"].as_str(),
                got["body"].as_str(),
                got["bct"].clone(),
                got["restores"].clone()
            ),
            (Some("restore"), Some("two"), json!(DEFAULT_BCT), json!(hex::encode(v2)))
        );
        // every version of the chain is still there by name, the tombstone included
        for (v, kind) in [(v1, "put"), (v2, "put"), (v3, "tombstone")] {
            let g = fx
                .call(0, &p("qa", "get"), json!({"key": key, "version": hex::encode(v)}))
                .await;
            assert_eq!(answer(&g)["kind"], kind, "{g:?}");
        }
        // a role member without write cannot restore (bob: agents, read + ask)
        let r = fx.call(1, &ap, restore(v1, "one", v4)).await;
        assert_eq!(code(&r), "acl_denied");

        // the ledger, whole, as the Python verifier reads it (gate P2): pinned in the vectors
        let (head, _) = fx.bus.ledger.head().await.unwrap().unwrap();
        let rows = fx.bus.ledger.range(0, head + 1).await.unwrap();
        let entries: Vec<J> = rows
            .iter()
            .map(|(i, hash, b)| json!({"i": i, "hash": hex::encode(hash), "entry": hex::encode(b)}))
            .collect();
        let steps: Vec<J> = [(i1, "put"), (i2, "put"), (i3, "tombstone"), (i4, "restore")]
            .iter()
            .map(|(i, op)| json!({"i": i, "op": op}))
            .collect();
        let doc = json!({
            "file": "space/versions.json",
            "generator": "plasma-core-core test space_call::tests::versions_end_to_end_on_the_topic",
            "note": "stage 1 §4 step 2 on the topic qa: the whole test ledger from index 0. \
                     Regenerate with PLASMA_CORE_WRITE_VECTORS=1; any other change is a diff to review.",
            "bus_id": fx.bus.cfg.bus_id,
            "ledger_pk": hex::encode(fx.bus.ledger_key.verifying_key().to_bytes()),
            "space": hex::encode(row.id),
            "key": key,
            "mid": hex::encode(sp::mid(&row.id, key)),
            "steps": steps,
            "entries": entries,
        });
        let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        if std::env::var_os("PLASMA_CORE_WRITE_VECTORS").is_some() {
            std::fs::write(VECTORS, &text).unwrap();
        }
        let pinned = std::fs::read_to_string(VECTORS).expect("spec/vectors/space/versions.json");
        assert!(
            pinned == text,
            "the bus's ledger is not the pinned vectors; review, then regenerate"
        );
    });
}

// ---- K4: the sealed conversation (§6 R6.1, F-193 §5.7, erratum 1) ----------------------------

const AUDIT: usize = 3;

/// The per-space audit key a starter mints (field 11): a throwaway, in memory only.
fn audit_pk() -> Vec<u8> {
    testkit::ident("space-audit-key", 9).kem_cose
}

/// A wrapped seed's stand-in: the bus never opens it, it checks only the hash (field 13).
fn seed() -> Vec<u8> {
    plasma_core_crypto::canonical::encode(&Value::Array(vec![
        Value::Bytes(vec![7; 40]),
        Value::Bytes(vec![8; 48]),
    ]))
    .unwrap()
}

/// A §12.3 frame wrapped to `kids`, ascending; the bus reads only its shape.
fn frame(kids: &[[u8; 16]]) -> String {
    let mut kids = kids.to_vec();
    kids.sort();
    let w = kids
        .iter()
        .map(|k| {
            Value::Array(vec![
                Value::Bytes(k.to_vec()),
                Value::Bytes(vec![1; 8]),
                Value::Bytes(vec![2; 8]),
            ])
        })
        .collect();
    hex::encode(
        plasma_core_crypto::canonical::encode(&Value::Array(vec![
            Value::Bytes(vec![3; 8]),
            Value::Bytes(vec![4; 8]),
            Value::Array(w),
        ]))
        .unwrap(),
    )
}

impl Fx {
    /// alice, bob, carol and `audit-reader` (index 3, the live master is its KEM key).
    async fn sealed_fx() -> Fx {
        Fx::with(vec![
            testkit::ident("alice", 1),
            testkit::ident("bob", 2),
            testkit::ident("carol", 3),
            testkit::ident("audit-reader", 4),
        ])
        .await
    }

    fn kem_kid(&self, who: usize) -> [u8; 16] {
        registry::kid_of(&self.ids[who].kem_cose)
    }

    /// The stage 1 record B: `sealed` absent, so sealed by default, with fields 11-13 and the seed.
    fn sealed_json(&self) -> J {
        let master = hex::encode(registry::kid_of(&testkit::ident("audit-reader", 4).kem_cose));
        json!({
            "v": 0,
            "class": "conversation",
            "parties": [["alice", ["read", "write"]], ["bob", ["read"]]],
            "auditor": {"kid": self.kid(), "witness": "none"},
            "retention": "ttl-90",
            "audit_pk": hex::encode(audit_pk()),
            "audit_master": master,
            "audit_seed_hash": hex::encode(plasma_core_crypto::hash::sha256(&seed())),
            "audit_seed": hex::encode(seed()),
        })
    }

    async fn start_sealed(&mut self) -> String {
        let rec = self.sealed_json();
        let r = self.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(status(&r), 200, "{r:?}");
        answer(&r)["space"].as_str().unwrap().to_string()
    }

    /// The frame alice, bob and the space's audit key are owed.
    fn good_frame(&self) -> String {
        frame(&[self.kem_kid(0), self.kem_kid(1), registry::kid_of(&audit_pk())])
    }
}

#[test]
fn a_sealed_by_default_create_keeps_the_seed_apart() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let row = fx.spaces.space_by_name(&name).await.unwrap().unwrap();
        let rec: J = serde_json::from_slice(&row.record).unwrap();
        assert!(rec.get("sealed").is_none(), "the default, as written");
        assert!(rec.get("audit_seed").is_none(), "the row keeps no wrapped seed");
        assert_eq!(rec["audit_pk"], json!(hex::encode(audit_pk())));
        let h = plasma_core_crypto::hash::sha256(&seed());
        assert_eq!(
            fx.spaces.audit_seed(&row.id).await.unwrap(),
            Some(seed()),
            "the space store holds it, from the same write (D1)"
        );
        assert_eq!(fx.bus.blobs.get(&h).await.unwrap(), None, "and nothing else does");
        // a party reads the record, and no seed comes with it
        let i = fx.call(1, &p(&name, "info"), json!({})).await;
        assert_eq!(status(&i), 200, "{i:?}");
        assert!(answer(&i).get("audit_seed").is_none());
    });
}

/// K4 before-live (spaces-spec §5.3): nothing of a space call's signed request is kept, so the
/// space store's copy is the only copy of the wrapped seed and a shred leaves none.
#[test]
fn no_blob_holds_the_wrapped_seed_or_a_space_request() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let row = fx.spaces.space_by_name(&name).await.unwrap().unwrap();
        assert_eq!(
            fx.bus.blobs.get(&row.id).await.unwrap(),
            None,
            "the create request is not kept"
        );
        // a write and a refused sealed create, which carries the seed too
        let f = fx.good_frame();
        let w = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": f}))
            .await;
        assert_eq!(status(&w), 200, "{w:?}");
        let mut bad = fx.sealed_json();
        bad["audit_master"] = json!(hex::encode([0xee; 16]));
        let r = fx.call(0, "/s/svc/space/noscope/create", bad).await;
        assert_eq!(refused_as(&r), (400, "bad_record".into()), "{r:?}");
        let s = seed();
        let hexs = hex::encode(&s);
        assert!(!fx.bus.blobs.any_holds(&s), "no blob holds the wrapped seed");
        assert!(
            !fx.bus.blobs.any_holds(hexs.as_bytes()),
            "nor its hex (the request's form)"
        );
        assert!(
            !fx.bus.blobs.any_holds(f.as_bytes()),
            "nor a write's request, which holds its body"
        );
    });
}

/// K4 (architect M1, security): the generic refusal and the pre-dispatch checks keep a request too;
/// none of them may keep a sealed create's seed (§5.3), nor may the generic service path
/// while the `space` table is off, nor a wrong service a sealed create was sent to.
#[test]
fn no_refusal_keeps_a_sealed_create() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let rec = fx.sealed_json();
        let s = seed();
        let hexs = hex::encode(&s);
        let mut cases: Vec<(String, String, usize)> = vec![
            ("/s/svc/space/noscope/nosuch".into(), "tool_not_listed".into(), 0),
            (p(&name, "create"), "scope_mismatch".into(), 0),
            ("/s/svc/space/noscope/create/".into(), "bad_path".into(), 0),
            ("/s/svc/Space/noscope/create".into(), "bad_path".into(), 0),
            ("/s/svc/memory/noscope/create".into(), "unknown_service".into(), 0),
        ];
        let deny = RegBody::Rule(RuleBody {
            effect: Effect::Deny,
            who: vec!["bob".into()],
            path: "/s/svc/space/**".into(),
            classes: vec![Class::Read, Class::Write],
        });
        assert!(fx.record("rule:no-bob", deny, T0 - 300).await.ok);
        cases.push(("/s/svc/space/noscope/create".into(), "policy_denied".into(), 1));
        for (path, want, who) in &cases {
            let r = fx.call(*who, path, rec.clone()).await;
            assert_eq!(code(&r), *want, "{path}: {r:?}");
            assert!(
                !fx.bus.blobs.any_holds(hexs.as_bytes()),
                "{want}: the seed's hex is kept"
            );
        }
        // over the per-minute limit
        fx.bus.cfg.call_writes_per_min = 0;
        fx.bus.cfg.call_reads_per_min = 0;
        let r = fx.call(0, "/s/svc/space/noscope/create", rec.clone()).await;
        assert_eq!(code(&r), "rate_limited", "{r:?}");
        assert!(
            !fx.bus.blobs.any_holds(hexs.as_bytes()),
            "rate_limited: the seed's hex is kept"
        );
        fx.bus.cfg.call_writes_per_min = 60;
        fx.bus.cfg.call_reads_per_min = 60;
        // the `space` table off: a space path falls through to the generic path
        let off = SvcTable {
            tools: Default::default(),
            audit_tool: None,
            ..table()
        };
        assert!(fx.record("svc:space", RegBody::Svc(off), T0 - 200).await.ok);
        let r = fx.call(0, "/s/svc/space/noscope/create", rec.clone()).await;
        assert!(!r.ok, "{r:?}");
        assert!(!fx.bus.blobs.any_holds(&s), "table off: the seed is kept");
        assert!(
            !fx.bus.blobs.any_holds(hexs.as_bytes()),
            "table off: the seed's hex is kept"
        );
    });
}

#[test]
fn sealed_records_that_fail_their_checks_make_nothing() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let good = fx.sealed_json();
        let mut cases: Vec<J> = vec![];
        let mut set = |k: &str, v: J| {
            let mut r = good.clone();
            r[k] = v;
            cases.push(r);
        };
        // (a) a master other than the live one
        set("audit_master", json!(hex::encode([0xee; 16])));
        // (b) a role in a sealed record (R6)
        set("parties", json!([["alice", ["read", "write"]], ["group:qa", ["read"]]]));
        // the audit reader is never a party
        set(
            "parties",
            json!([["alice", ["read", "write"]], ["audit-reader", ["read"]]]),
        );
        set("audit_pk", json!("00"));
        set("audit_seed_hash", json!(hex::encode([0; 32])));
        set("audit_seed", json!(hex::encode(vec![1u8; MAX_AUDIT_SEED + 1])));
        set("sealed", json!("yes"));
        // (c) each of 11-13 missing, and the seed
        for k in ["audit_pk", "audit_master", "audit_seed_hash", "audit_seed"] {
            let mut r = good.clone();
            r.as_object_mut().unwrap().remove(k);
            cases.push(r);
        }
        // an unsealed record carrying any of them
        for k in ["audit_pk", "audit_master", "audit_seed_hash", "audit_seed"] {
            let mut r = fx.record_json(json!([["alice", ["read", "write"]]]));
            r[k] = good[k].clone();
            cases.push(r);
        }
        let before = fx.spaces.mine("alice").await.unwrap().len();
        for rec in cases {
            let r = fx.call(0, "/s/svc/space/noscope/create", rec.clone()).await;
            assert_eq!(refused_as(&r), (400, "bad_record".into()), "{rec}");
        }
        assert_eq!(fx.spaces.mine("alice").await.unwrap().len(), before, "nothing made");
    });
}

#[test]
fn with_no_live_master_no_sealed_space_is_made() {
    block_on(async {
        // no `audit-reader` enrolled
        let mut fx = Fx::new().await;
        let rec = Fx::sealed_fx().await.sealed_json();
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(refused_as(&r), (400, "bad_record".into()));
        assert!(
            answer(&r)["detail"].as_str().unwrap().contains("no live audit master"),
            "{r:?}"
        );
        assert!(fx.spaces.mine("alice").await.unwrap().is_empty());
    });
}

#[test]
fn a_sealed_append_is_the_frame_to_exactly_the_parties_and_the_audit_key() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let (a, b, c, k) = (
            fx.kem_kid(0),
            fx.kem_kid(1),
            fx.kem_kid(2),
            registry::kid_of(&audit_pk()),
        );
        for (args, want) in [
            (json!({"body": "plain"}), (400, "bad_args")),
            (json!({"body_hex": "zz"}), (400, "bad_args")),
            (json!({"body_hex": "00"}), (400, "bad_args")),
            (json!({"body_hex": frame(&[a, k])}), (403, "membership_mismatch")),
            (json!({"body_hex": frame(&[a, b])}), (403, "membership_mismatch")),
            (json!({"body_hex": frame(&[a, b, c, k])}), (403, "membership_mismatch")),
            (
                json!({"body_hex": frame(&[a, b, fx.kem_kid(AUDIT)])}),
                (403, "membership_mismatch"),
            ),
            (json!({"body": "x", "body_hex": fx.good_frame()}), (400, "bad_args")),
            // the right kids, one wrapped twice: refused, never counted as a set
            (json!({"body_hex": frame(&[a, a, b, k])}), (400, "bad_args")),
            (json!({"body_hex": frame(&[a, b, k, k])}), (400, "bad_args")),
        ] {
            let r = fx.call(0, &p(&name, "append"), args.clone()).await;
            assert_eq!(refused_as(&r), (want.0, want.1.into()), "{args}");
        }
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.head(&id).await.unwrap().unwrap().seq, 0, "nothing written");
        let f = fx.good_frame();
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": f}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let g = fx.call(1, &p(&name, "get"), json!({"key": "m"})).await;
        assert_eq!(answer(&g)["body_hex"], json!(f), "bob reads the frame back");
        // a tombstone carries no body, so no frame
        let v = answer(&r)["version"].clone();
        let t = fx
            .call(
                0,
                &p(&name, "append"),
                json!({"key": "m", "kind": "tombstone", "prev": v}),
            )
            .await;
        assert_eq!(status(&t), 200, "{t:?}");
    });
}

#[test]
fn every_audit_read_is_its_own_entry_and_describes_the_bytes() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let f = fx.good_frame();
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": f}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        // the key fetch: info with the wrapped seed
        let n0 = fx.entries().await;
        let i = fx.call(AUDIT, &p(&name, "info"), json!({"reason": "stage 1 P5"})).await;
        assert_eq!(status(&i), 200, "{i:?}");
        assert_eq!(answer(&i)["audit_seed"], json!(hex::encode(seed())));
        assert_eq!(fx.entries().await, n0 + 1);
        let e = space_entry(&fx, n0).await;
        let lsp::Body::AuditRead(ar) = &e.body else {
            panic!("{e:?}")
        };
        assert_eq!((ar.act, ar.range, ar.space), (lsp::AuditAct::Key, None, id));
        assert_eq!(ar.reader, "audit-reader");
        assert_eq!(ar.reason, "stage 1 P5");
        let Value::Bytes(bytes) = field(&i, 2) else { panic!() };
        assert_eq!(
            ar.served_hash,
            plasma_core_crypto::hash::sha256(&bytes),
            "the entry names the bytes served"
        );
        // ten reads are ten entries: never folded
        for k in 0..10u64 {
            let r = fx.call(AUDIT, &p(&name, "read"), json!({"reason": "why"})).await;
            assert_eq!(status(&r), 200, "{r:?}");
            assert_eq!(
                answer(&r)["entries"][0]["body_hex"],
                json!(f),
                "from seq 0, no cursor of its own"
            );
            assert_eq!(fx.entries().await, n0 + 2 + k);
            let e = space_entry(&fx, n0 + 1 + k).await;
            let lsp::Body::AuditRead(ar) = &e.body else {
                panic!("{e:?}")
            };
            assert_eq!((ar.act, ar.range, ar.head), (lsp::AuditAct::Read, Some((1, 1)), 1));
        }
        let g = fx
            .call(AUDIT, &p(&name, "get"), json!({"key": "m", "reason": "why"}))
            .await;
        assert_eq!(status(&g), 200, "{g:?}");
        let l = fx.call(AUDIT, &p(&name, "list"), json!({"reason": "why"})).await;
        assert_eq!(status(&l), 200, "{l:?}");
        assert_eq!(fx.entries().await, n0 + 13);
        // and it is in nobody's view of the parties
        let i = fx.call(0, &p(&name, "info"), json!({})).await;
        assert!(!answer(&i).to_string().contains("audit-reader"));
    });
}

#[test]
fn the_audit_reader_has_the_audit_read_path_and_nothing_else() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let f = fx.good_frame();
        let why = "why";
        for (path, args) in [
            (p(&name, "append"), json!({"body_hex": f, "reason": why})),
            (p(&name, "mark"), json!({"upto": 0, "reason": why})),
            (p(&name, "leave"), json!({"reason": why})),
            ("/s/svc/space/noscope/mine".into(), json!({"reason": why})),
            ("/s/svc/space/noscope/create".into(), fx.sealed_json()),
            (p(&format!("c-{}", "b".repeat(30)), "read"), json!({"reason": why})),
            ("/s/svc/other/x/y".into(), json!({})),
        ] {
            let n0 = fx.entries().await;
            let r = fx.call(AUDIT, &path, args).await;
            assert_eq!(code(&r), "acl_denied", "{path}");
            assert_eq!(fx.entries().await, n0 + 1, "{path}: ledgered");
        }
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.head(&id).await.unwrap().unwrap().seq, 0, "nothing written");
        // a reason is required
        for args in [json!({}), json!({"reason": ""}), json!({"reason": "x".repeat(257)})] {
            let r = fx.call(AUDIT, &p(&name, "read"), args.clone()).await;
            assert_eq!(refused_as(&r), (400, "bad_args".into()), "{args}");
        }
        // every op that is not a call
        fx.nonce += 1;
        let ts = T0 + i64::from(fx.nonce);
        let req = testkit::request(BUS, &fx.ids[AUDIT], Args::InboxSummary, fx.nonce, ts);
        let n0 = fx.entries().await;
        let r = fx
            .bus
            .handle_spaces("inbox_summary", &req, ts, "t", &mut NoForward, &mut fx.spaces)
            .await;
        assert_eq!(code(&r), "acl_denied");
        assert_eq!(fx.entries().await, n0 + 1, "ledgered");
    });
}

#[test]
fn the_refused_reader_on_the_sealed_space_answers_as_a_missing_one() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let missing = p(&format!("c-{}", "b".repeat(30)), "read");
        for tool in ["read", "info"] {
            let n0 = fx.entries().await;
            let held = fx.call(2, &p(&name, tool), json!({})).await;
            let gone = fx.call(2, &missing.replace("read", tool), json!({})).await;
            assert_eq!(code(&held), "acl_denied", "{tool}");
            assert_eq!(field(&held, 2), field(&gone, 2), "{tool}: the same bytes");
            assert_eq!(fx.entries().await, n0 + 2, "{tool}: ledgered");
        }
    });
}

// ---- K2 C1: an auditor identity holds no right through a role or `*` (R6.1) -----------------

#[test]
fn an_auditor_in_a_role_or_under_star_holds_nothing() {
    block_on(async {
        let mut fx = Fx::new().await;
        // carol is a ledger auditor; `agents` takes her before any space names it
        fx.bus.cfg.auditors = vec!["carol".into()];
        for (s, b) in [
            ("group:qa", group(&["alice"])),
            ("group:agents", group(&["alice", "bob", "carol"])),
        ] {
            let r = fx.record(s, b, T0 - 500).await;
            assert!(r.ok, "{s}: {r:?}");
        }
        let t = fx.topic("qa");
        assert!(fx.record("space:qa", RegBody::Space(t), T0 - 400).await.ok);
        let r = fx
            .call(0, &p("qa", "append"), json!({"key": "k1", "body": "hello"}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        assert_eq!(fx.changed(1).await, int(1), "bob, through the role");
        assert_eq!(fx.changed(2).await, int(0), "key 4: not the auditor");
        for tool in ["read", "info"] {
            let r = fx.call(2, &p("qa", tool), json!({})).await;
            assert_eq!(code(&r), "acl_denied", "{tool}");
        }
        let m = answer(&fx.call(2, "/s/svc/space/noscope/mine", json!({})).await);
        assert_eq!(m["spaces"], json!([]), "{m}");
        // and a live space's role never takes one
        let r = fx.record("group:qa", group(&["alice", "carol"]), T0 - 300).await;
        assert!(detail(&r).contains("auditor"), "{r:?}");
        // `audit-reader` in any group is refused by the registry itself (identity §5.7 A8):
        // no such entry can be signed, so it never reaches the bus.
        let e = RegEntry {
            op: registry::RegOp::Group,
            subject: "group:qa".into(),
            body: group(&["alice", "audit-reader"]),
            prev: None,
            ts: T0 - 300,
            by: vec!["admin0".into(), "admin1".into()],
        };
        assert_eq!(
            e.validate().unwrap_err().to_string(),
            "bad_header: group: members reserved"
        );
        assert!(
            sign_entry(
                &e,
                BUS,
                &[(&fx.adm.a0.sk, fx.adm.a0.kid), (&fx.adm.a1.sk, fx.adm.a1.kid)]
            )
            .is_err()
        );
        // a group no space names may still list one (rules are §10's business, not R6.1's)
        assert!(fx.record("group:other", group(&["carol"]), T0 - 300).await.ok);
    });
}

#[test]
fn star_names_every_live_identity_but_an_auditor() {
    block_on(async {
        let mut fx = Fx::new().await;
        fx.bus.cfg.auditors = vec!["carol".into()];
        assert!(fx.record("group:qa", group(&["alice"]), T0 - 500).await.ok);
        let mut t = fx.topic("open");
        t.parties = vec![
            ("group:qa".into(), vec!["read".into(), "write".into()]),
            ("*".into(), vec!["read".into()]),
        ];
        t.notice = "none".into();
        let r = fx.record("space:open", RegBody::Space(t), T0 - 400).await;
        assert!(r.ok, "{r:?}");
        let r = fx
            .call(0, &p("open", "append"), json!({"key": "k1", "body": "hi"}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let r = fx.call(1, &p("open", "read"), json!({})).await;
        assert_eq!(status(&r), 200, "bob, by `*`: {r:?}");
        let r = fx.call(2, &p("open", "read"), json!({})).await;
        assert_eq!(code(&r), "acl_denied", "the auditor, never by `*`");
    });
}

#[test]
fn a_topic_names_only_active_identities() {
    block_on(async {
        let mut fx = Fx::new().await;
        let enrol = registry::entry_hash(&testkit::enrol_entry(BUS, &fx.adm, &fx.ids[1], T0 - 3600));
        fx.heads.push(("bob".into(), enrol));
        assert!(
            fx.record("bob", RegBody::Suspend { reason: "test".into() }, T0 - 500)
                .await
                .ok
        );
        let mut t = fx.topic("qa");
        t.parties = vec![("bob".into(), vec!["read".into(), "write".into()])];
        let r = fx.record("space:qa", RegBody::Space(t), T0 - 400).await;
        assert!(detail(&r).contains("not enrolled and active"), "{r:?}");
    });
}

// ---- K4 rulings D2, D4, D5, A8 (architect) ----------------------------------------------

impl Fx {
    /// An unsealed conversation alice starts, with bob a reader.
    async fn start_unsealed(&mut self) -> String {
        let mut rec = self.sealed_json();
        let o = rec.as_object_mut().unwrap();
        for k in ["audit_pk", "audit_master", "audit_seed_hash", "audit_seed"] {
            o.remove(k);
        }
        o.insert("sealed".into(), json!(false));
        let r = self.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(status(&r), 200, "{r:?}");
        answer(&r)["space"].as_str().unwrap().to_string()
    }
}

#[test]
fn the_audit_reader_on_an_unsealed_space_reads_and_gets_no_seed() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_unsealed().await;
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.audit_seed(&id).await.unwrap(), None);
        let n0 = fx.entries().await;
        let i = fx.call(AUDIT, &p(&name, "info"), json!({"reason": "why"})).await;
        assert_eq!(status(&i), 200, "{i:?}");
        assert!(answer(&i).get("audit_seed").is_none(), "unsealed: no seed (D2)");
        let e = space_entry(&fx, n0).await;
        let lsp::Body::AuditRead(ar) = &e.body else {
            panic!("{e:?}")
        };
        assert_eq!(
            (ar.act, ar.range),
            (lsp::AuditAct::Read, None),
            "act read, no range (D2)"
        );
    });
}

#[test]
fn the_audit_readers_args_are_refused_whether_or_not_the_space_exists() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let missing = format!("c-{}", "b".repeat(30));
        for (tool, args) in [
            ("read", json!({})),
            ("read", json!({"reason": "x".repeat(257)})),
            ("info", json!({"reason": "why", "extra": 1})),
        ] {
            let held = fx.call(AUDIT, &p(&name, tool), args.clone()).await;
            let gone = fx.call(AUDIT, &p(&missing, tool), args.clone()).await;
            assert_eq!(refused_as(&held), (400, "bad_args".into()), "{tool} {args}");
            assert_eq!(field(&held, 2), field(&gone, 2), "{tool} {args}: the same bytes (D4)");
        }
    });
}

#[test]
fn body_hex_is_for_a_sealed_space_only() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_unsealed().await;
        let n0 = fx.entries().await;
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": "00ff"}))
            .await;
        assert_eq!(refused_as(&r), (400, "bad_args".into()), "{r:?}");
        assert_eq!(fx.entries().await, n0 + 1, "ledgered");
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(
            fx.spaces.head(&id).await.unwrap().unwrap().seq,
            0,
            "nothing written (D5)"
        );
        let r = fx.call(0, &p(&name, "append"), json!({"key": "m", "body": "ok"})).await;
        assert_eq!(status(&r), 200, "{r:?}");
    });
}

#[test]
fn the_audit_reader_cannot_put_on_a_topic_or_send() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        for (s, b) in [
            ("group:qa", group(&["alice"])),
            ("group:agents", group(&["alice", "bob"])),
        ] {
            assert!(fx.record(s, b, T0 - 500).await.ok, "{s}");
        }
        let t = fx.topic("qa");
        assert!(fx.record("space:qa", RegBody::Space(t), T0 - 400).await.ok);
        let n0 = fx.entries().await;
        let r = fx
            .call(
                AUDIT,
                &p("qa", "append"),
                json!({"key": "k", "body": "x", "reason": "why"}),
            )
            .await;
        assert_eq!(code(&r), "acl_denied", "{r:?}");
        assert_eq!(fx.entries().await, n0 + 1, "ledgered");
        // a topic's row is made on its first write: none is nothing written
        let row = fx.spaces.space_by_name("qa").await.unwrap();
        assert!(
            row.is_none()
                || fx
                    .spaces
                    .head(&row.unwrap().id)
                    .await
                    .unwrap()
                    .is_none_or(|h| h.seq == 0)
        );
        // send: refused at the op gate, nothing queued
        fx.nonce += 1;
        let ts = T0 + i64::from(fx.nonce);
        let m = testkit::ctl(BUS, &fx.ids[AUDIT], "alice", [7; 16], 1, 1, None, b"x", fx.nonce, ts);
        let req = testkit::request(BUS, &fx.ids[AUDIT], Args::Send { message: m }, fx.nonce, ts);
        let n0 = fx.entries().await;
        let r = fx
            .bus
            .handle_spaces("send", &req, ts, "t", &mut NoForward, &mut fx.spaces)
            .await;
        assert_eq!(code(&r), "acl_denied", "{r:?}");
        assert_eq!(fx.entries().await, n0 + 1, "ledgered");
        let q = fx.bus.queue.stats("inbox:alice", ts + 1).await.unwrap();
        assert_eq!((q.deliverable, q.in_flight), (0, 0), "nothing queued");
    });
}

#[test]
fn an_outsider_sending_a_reason_gets_no_audit_read() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        let missing = format!("c-{}", "b".repeat(30));
        for tool in ["read", "info"] {
            let n0 = fx.entries().await;
            let args = json!({"reason": "why"});
            let held = fx.call(2, &p(&name, tool), args.clone()).await;
            let gone = fx.call(2, &p(&missing, tool), args).await;
            assert_eq!(code(&held), "acl_denied", "{tool}");
            assert_eq!(field(&held, 2), field(&gone, 2), "{tool}: the same bytes");
            assert_eq!(fx.entries().await, n0 + 2, "{tool}: ledgered");
            for i in n0..n0 + 2 {
                let (_, _, b) = fx.bus.ledger.range(i, i + 1).await.unwrap().remove(0);
                let r = ledger::read(&b, &fx.bus.ledger_key.verifying_key(), &fx.bus.cfg.bus_id).unwrap();
                assert!(
                    !matches!(&r, ledger::Read::Space(e) if matches!(e.body, lsp::Body::AuditRead(_))),
                    "{tool}: no audit_read for an outsider"
                );
            }
        }
    });
}

/// The space-kind entries the ledger holds from index `from` on.
async fn space_entries_from(fx: &Fx, from: u64) -> Vec<lsp::SpaceEntry> {
    let to = fx.entries().await;
    let mut out = vec![];
    for (_, _, b) in fx.bus.ledger.range(from, to).await.unwrap() {
        if let ledger::Read::Space(e) =
            ledger::read(&b, &fx.bus.ledger_key.verifying_key(), &fx.bus.cfg.bus_id).unwrap()
        {
            out.push(*e);
        }
    }
    out
}

/// No bytes of an answer: a refusal of the bus carries text only.
fn serves_no_bytes(r: &Response) -> bool {
    let Value::Map(m) = &r.body else { panic!("{r:?}") };
    !r.ok && m.iter().all(|(_, v)| !matches!(v, Value::Bytes(_)))
}

/// K4 before stage 2 (architect): the ledger append is injected to fail. Then the audit
/// reader's key fetch and read serve nothing, a sealed create makes no space and keeps no
/// seed, and an append moves no head. Each is `store_unavailable`, and each goes through
/// once the fault is spent.
#[test]
fn a_ledger_append_that_fails_serves_nothing_and_writes_nothing() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        // a sealed create
        let n0 = fx.entries().await;
        fx.bus.ledger.fail_appends(1);
        // built here so the would-be id (the request hash) is known
        let ts = T0 + i64::from(fx.nonce);
        let rec = fx.sealed_json();
        let req = fx.req(0, "/s/svc/space/noscope/create", &rec, None, ts);
        let failed_id = plasma_core_crypto::sha256(&req);
        let r = fx
            .bus
            .handle_spaces("call", &req, ts, "t", &mut NoForward, &mut fx.spaces)
            .await;
        fx.bus.ledger.fail_appends(0);
        assert_eq!(code(&r), "store_unavailable", "{r:?}");
        assert!(serves_no_bytes(&r), "{r:?}");
        assert!(space_entries_from(&fx, n0).await.is_empty(), "no space_create entry");
        assert!(fx.spaces.mine("alice").await.unwrap().is_empty(), "no space");
        assert_eq!(
            fx.spaces.audit_seed(&failed_id).await.unwrap(),
            None,
            "no seed stored ahead of its space"
        );
        assert!(
            fx.spaces.space(&failed_id).await.unwrap().is_none(),
            "no row under that id"
        );
        let name = fx.start_sealed().await; // the same record again: no row was left behind
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.audit_seed(&id).await.unwrap(), Some(seed()));
        // an append
        let f = fx.good_frame();
        let n0 = fx.entries().await;
        let head = fx.spaces.head(&id).await.unwrap().unwrap();
        fx.bus.ledger.fail_appends(1);
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": f}))
            .await;
        fx.bus.ledger.fail_appends(0);
        assert_eq!(code(&r), "store_unavailable", "{r:?}");
        assert!(space_entries_from(&fx, n0).await.is_empty(), "no version entry");
        assert_eq!(
            fx.spaces.head(&id).await.unwrap().unwrap(),
            head,
            "the head did not move"
        );
        assert_eq!(fx.spaces.memory(&id, "m").await.unwrap(), None);
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": f}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        // the audit reader: the key fetch, a read, a get and a list
        for (tool, body) in [
            ("info", json!({"reason": "fault"})),
            ("read", json!({"reason": "fault"})),
            ("get", json!({"key": "m", "reason": "fault"})),
            ("list", json!({"reason": "fault"})),
        ] {
            let n0 = fx.entries().await;
            fx.bus.ledger.fail_appends(1);
            let r = fx.call(AUDIT, &p(&name, tool), body.clone()).await;
            fx.bus.ledger.fail_appends(0);
            assert_eq!(code(&r), "store_unavailable", "{tool}: {r:?}");
            assert!(serves_no_bytes(&r), "{tool}: nothing served: {r:?}");
            assert!(
                space_entries_from(&fx, n0).await.is_empty(),
                "{tool}: no audit_read entry"
            );
            let r = fx.call(AUDIT, &p(&name, tool), body).await;
            assert_eq!(status(&r), 200, "{tool}: {r:?}");
            let e = space_entries_from(&fx, n0).await;
            assert!(
                matches!(
                    e.as_slice(),
                    [lsp::SpaceEntry {
                        body: lsp::Body::AuditRead(_),
                        ..
                    }]
                ),
                "{tool}: one audit_read, from the retry: {e:?}"
            );
        }
        assert_eq!(
            fx.spaces.audit_seed(&id).await.unwrap(),
            Some(seed()),
            "the seed is kept"
        );
    });
}

// ---- K4 security LOW: the registry moves under a sealed conversation -------------------------

impl Fx {
    /// `who`'s enrol entry as the head of its chain, so an entry can follow it.
    fn chain_from_enrol(&mut self, who: usize) {
        let enrol = registry::entry_hash(&testkit::enrol_entry(BUS, &self.adm, &self.ids[who], T0 - 3600));
        let name = self.ids[who].name.to_string();
        self.heads.retain(|(s, _)| *s != name);
        self.heads.push((name, enrol));
    }

    /// `who` rotates its KEM key to `new` (subject-signed only, §9.3).
    async fn rotate_kem(&mut self, who: usize, new: &Id, ts: i64) -> Response {
        let id = &self.ids[who];
        let subject = id.name.to_string();
        let new_kid = registry::kid_of(&new.kem_cose);
        let pop = registry::make_pop(&id.sk, id.name, &id.kid, &new_kid, ts, BUS).unwrap();
        let prev = self.heads.iter().find(|(s, _)| *s == subject).map(|h| h.1);
        let e = RegEntry {
            op: registry::RegOp::RotateKem,
            subject: subject.clone(),
            body: RegBody::RotateKem {
                new_key: new.kem_cose.clone(),
                pop,
            },
            prev,
            ts,
            by: vec![subject.clone()],
        };
        let entry = sign_entry(&e, BUS, &[(&id.sk, id.kid)]).unwrap();
        let hash = registry::entry_hash(&entry);
        self.nonce += 1;
        let req = testkit::request(BUS, &self.ids[0], Args::Admin { entry }, self.nonce, ts);
        let r = self.bus.handle("admin", &req, ts, "t").await;
        if r.ok {
            self.heads.retain(|(s, _)| *s != subject);
            self.heads.push((subject, hash));
        }
        r
    }
}

#[test]
fn a_suspended_audit_reader_is_no_live_master() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        fx.chain_from_enrol(AUDIT);
        let r = fx
            .record("audit-reader", RegBody::Suspend { reason: "test".into() }, T0 - 500)
            .await;
        assert!(r.ok, "{r:?}");
        let r = fx.call(0, "/s/svc/space/noscope/create", fx.sealed_json()).await;
        assert_eq!(refused_as(&r), (400, "bad_record".into()), "{r:?}");
        assert!(
            answer(&r)["detail"].as_str().unwrap().contains("no live audit master"),
            "{r:?}"
        );
        assert!(fx.spaces.mine("alice").await.unwrap().is_empty(), "nothing made");
    });
}

#[test]
fn after_a_kem_rotation_the_old_master_kid_is_a_bad_record() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        fx.chain_from_enrol(AUDIT);
        let new = testkit::ident_from("audit-reader", [4; 32], [44; 32]);
        let r = fx.rotate_kem(AUDIT, &new, T0 - 500).await;
        assert!(r.ok, "{r:?}");
        // the record still names the enrolled KEM kid in field 12
        let r = fx.call(0, "/s/svc/space/noscope/create", fx.sealed_json()).await;
        assert_eq!(refused_as(&r), (400, "bad_record".into()), "old kid: {r:?}");
        assert!(answer(&r)["detail"].as_str().unwrap().contains("audit_master"), "{r:?}");
        assert!(fx.spaces.mine("alice").await.unwrap().is_empty(), "nothing made");
        let mut rec = fx.sealed_json();
        rec["audit_master"] = json!(hex::encode(registry::kid_of(&new.kem_cose)));
        let r = fx.call(0, "/s/svc/space/noscope/create", rec).await;
        assert_eq!(status(&r), 200, "the current kid: {r:?}");
    });
}

#[test]
fn a_party_suspended_after_create_is_owed_no_new_body() {
    block_on(async {
        let mut fx = Fx::sealed_fx().await;
        let name = fx.start_sealed().await;
        fx.chain_from_enrol(1);
        let r = fx
            .record("bob", RegBody::Suspend { reason: "test".into() }, T0 - 500)
            .await;
        assert!(r.ok, "{r:?}");
        let (a, k) = (fx.kem_kid(0), registry::kid_of(&audit_pk()));
        // the frame made at create time, still wrapped to bob
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": fx.good_frame()}))
            .await;
        assert_eq!(refused_as(&r), (403, "membership_mismatch".into()), "{r:?}");
        let id = fx.spaces.space_by_name(&name).await.unwrap().unwrap().id;
        assert_eq!(fx.spaces.head(&id).await.unwrap().unwrap().seq, 0, "nothing written");
        // R6 / D5: the live parties and the audit key only
        let r = fx
            .call(0, &p(&name, "append"), json!({"key": "m", "body_hex": frame(&[a, k])}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
    });
}

// --- F-203 B2 (erratum 9 rev 2): the registry pair, `registry` at i and the kind at i + 1 ---

/// The `registry` entry at ledger index `i`: its ref (the registry entry hash) and labels.
async fn registry_at(fx: &Fx, i: u64) -> (Option<Hash>, Vec<String>) {
    let (_, _, b) = fx.bus.ledger.range(i, i + 1).await.unwrap().remove(0);
    match ledger::read(&b, &fx.bus.ledger_key.verifying_key(), &fx.bus.cfg.bus_id).unwrap() {
        ledger::Read::Known(e) if e.ev == Ev::Registry => (e.ref_, e.labels.clone()),
        other => panic!("not a registry entry: {other:?}"),
    }
}

impl Fx {
    fn head_of(&self, subject: &str) -> Hash {
        self.heads.iter().find(|(s, _)| s == subject).unwrap().1
    }

    /// Writes `body` to `subject`; asserts it took and wrote `n` ledger entries. Returns the
    /// registry entry's index and hash.
    async fn record_n(&mut self, subject: &str, body: RegBody, ts: i64, n: u64) -> (u64, Hash) {
        let i = self.entries().await;
        let r = self.record(subject, body, ts).await;
        assert!(r.ok, "{subject}: {r:?}");
        assert_eq!(self.entries().await, i + n, "{subject}: entries written");
        let h = self.head_of(subject);
        assert_eq!(
            registry_at(self, i).await.0,
            Some(h),
            "{subject}: the registry entry is at i"
        );
        (i, h)
    }

    async fn role_change(&mut self, subject: &str, body: RegBody, ts: i64) -> (lsp::RoleChange, Hash) {
        let (i, h) = self.record_n(subject, body, ts, 2).await;
        let e = space_entry(self, i + 1).await;
        assert_eq!(e.i, i + 1);
        assert_eq!(
            registry_at(self, i).await.1,
            e.labels,
            "the pair carries one set of labels"
        );
        let lsp::Body::RoleChange(c) = e.body else {
            panic!("{e:?}")
        };
        assert_eq!(c.entry, h, "key 6: the registry entry hash");
        (c, h)
    }

    fn admin_kids(&self) -> Vec<[u8; 16]> {
        let mut k = vec![self.adm.a0.kid, self.adm.a1.kid];
        k.sort_unstable();
        k
    }
}

#[test]
fn op_space_writes_registry_then_space_create_and_a_later_one_registry_only() {
    block_on(async {
        let mut fx = Fx::new().await;
        for (s, b) in [
            ("group:qa", group(&["alice"])),
            ("group:agents", group(&["alice", "bob"])),
        ] {
            let r = fx.record(s, b, T0 - 500).await;
            assert!(r.ok, "{s}: {r:?}");
        }
        let t = fx.topic("qa");
        let (i, h) = fx.record_n("space:qa", RegBody::Space(t.clone()), T0 - 400, 2).await;
        let e = space_entry(&fx, i + 1).await;
        assert_eq!((e.i, e.actor.as_str(), e.outcome.as_str()), (i + 1, "alice", "ok"));
        assert!(e.labels.contains(&"op-space".to_string()), "{:?}", e.labels);
        let lsp::Body::SpaceCreate(c) = e.body else {
            panic!("{e:?}")
        };
        assert_eq!(c.space, h, "key 1: the topic id is its first registry entry hash");
        assert_eq!(c.entry, Some(h), "key 3: the same");
        // key 2: the record as the registry body writes it, text names as keys
        let Value::Map(m) = &c.record else {
            panic!("{:?}", c.record)
        };
        let get = |k: &str| m.iter().find(|(x, _)| x.as_text() == Some(k)).map(|(_, v)| v.clone());
        assert!(m.iter().all(|(k, _)| k.as_text().is_some()), "text keys: {m:?}");
        assert_eq!(get("name"), Some(Value::Text("qa".into())));
        assert_eq!(get("class"), Some(Value::Text(TOPIC.into())));
        assert_eq!(get("nonce"), Some(Value::Text("n1".into())));
        assert_eq!(get("audit_seed"), None);
        // a later record of the same space: `registry` only
        let mut t2 = t;
        t2.nonce = Some("n2".into());
        fx.record_n("space:qa", RegBody::Space(t2), T0 - 300, 1).await;
    });
}

#[test]
fn op_group_writes_role_change_first_change_and_retirement() {
    block_on(async {
        let mut fx = Fx::new().await;
        let kids = fx.admin_kids();
        // first record: every member added
        let (c, _) = fx.role_change("group:qa", group(&["bob", "alice"]), T0 - 500).await;
        assert_eq!(c.role, "group:qa");
        assert_eq!((c.added, c.removed), (vec!["alice".into(), "bob".into()], vec![]));
        assert_eq!(c.signers, kids, "key 4: the entry's kids, ascending");
        assert!(!c.read_only);
        // a change: the difference both ways
        let (c, _) = fx.role_change("group:qa", group(&["carol", "bob"]), T0 - 490).await;
        assert_eq!(
            (c.added, c.removed),
            (vec!["carol".to_string()], vec!["alice".to_string()])
        );
        // no change: refused, and neither entry written
        let n = fx.entries().await;
        let head = fx.head_of("group:qa");
        let r = fx.record("group:qa", group(&["bob", "carol"]), T0 - 480).await;
        assert!(detail(&r).contains("changes nothing"), "{r:?}");
        assert_eq!(fx.head_of("group:qa"), head);
        let after: Vec<_> = space_entries_from(&fx, n).await;
        assert!(after.is_empty(), "no role_change for a refused record: {after:?}");
        assert_eq!(
            registry_count(&fx, n).await,
            0,
            "no registry entry for a refused record"
        );
        // the mode alone: no member changes, `registry` only
        let qm = RegBody::Group(plasma_core_proto::svc::GroupBody {
            members: vec!["bob".into(), "carol".into()],
            mode: plasma_core_proto::svc::GroupMode::Queue,
        });
        fx.record_n("group:qa", qm, T0 - 470, 1).await;
        // retirement: every former member removed
        let (c, _) = fx.role_change("group:qa", group(&[]), T0 - 460).await;
        assert_eq!(
            (c.added, c.removed),
            (vec![], vec!["bob".to_string(), "carol".to_string()])
        );
    });
}

async fn registry_count(fx: &Fx, from: u64) -> usize {
    let to = fx.entries().await;
    let mut n = 0;
    for (_, _, b) in fx.bus.ledger.range(from, to).await.unwrap() {
        if let ledger::Read::Known(e) =
            ledger::read(&b, &fx.bus.ledger_key.verifying_key(), &fx.bus.cfg.bus_id).unwrap()
            && e.ev == Ev::Registry
        {
            n += 1;
        }
    }
    n
}

/// Erratum 9 item 7: the second write of the pair fails, so neither entry is in the ledger.
#[test]
fn a_pair_whose_second_ledger_write_fails_writes_neither_entry() {
    block_on(async {
        let mut fx = Fx::new().await;
        let n = fx.entries().await;
        fx.bus.ledger.fail_appends(1);
        let r = fx.record("group:qa", group(&["alice"]), T0 - 500).await;
        fx.bus.ledger.fail_appends(0);
        assert_eq!(code(&r), "store_unavailable", "{r:?}");
        assert_eq!(fx.entries().await, n, "neither entry");
    });
}

/// Erratum 9 item 8: a registry-made topic's row names its `space_create` at i + 1.
#[test]
fn a_registry_topic_row_names_its_space_create_at_i_plus_1() {
    block_on(async {
        let mut fx = Fx::with_topic().await;
        let r = fx
            .call(0, &p("qa", "append"), json!({"key": "k1", "body": "hello"}))
            .await;
        assert_eq!(status(&r), 200, "{r:?}");
        let row = fx.spaces.space_by_name("qa").await.unwrap().unwrap();
        let h = fx.head_of("space:qa");
        assert_eq!(row.id, h);
        let e = space_entry(&fx, row.ledger).await;
        assert!(
            matches!(&e.body, lsp::Body::SpaceCreate(c) if c.entry == Some(h)),
            "{e:?}"
        );
        assert_eq!(registry_at(&fx, row.ledger - 1).await.0, Some(h), "registry at i");
    });
}

/// F-215, a paired kind: the registry took a `group` record and the ledger lost both entries
/// of its pair. The next op recovers it as a pair: its `registry` entry with the `recovered`
/// label at i, its role_change at i + 1, by the entry's first signer; then the op's own pair.
#[test]
fn a_group_record_the_ledger_missed_is_recovered_as_its_pair() {
    block_on(async {
        let mut fx = Fx::new().await;
        let kids = fx.admin_kids();
        let i = fx.entries().await;
        fx.bus.ledger.fail_appends(1);
        let r = fx.record("group:qa", group(&["bob", "alice"]), T0 - 500).await;
        assert_eq!(r.code().as_deref(), Some("store_unavailable"), "{r:?}");
        assert_eq!(fx.entries().await, i, "neither entry of the pair");
        let h = registry::entry_hash(&fx.bus.registry.entries("group:qa").await.unwrap().last().unwrap().1);
        fx.heads.push(("group:qa".into(), h));
        fx.bus.ledger.fail_appends(0);
        let r = fx.record("group:agents", group(&["alice"]), T0 - 490).await;
        assert!(r.ok, "{r:?}");
        let (ref_, labels) = registry_at(&fx, i).await;
        assert_eq!(ref_, Some(h));
        assert_eq!(
            (labels.first().map(String::as_str), labels.last().map(String::as_str)),
            (Some("op-group"), Some("recovered")),
            "{labels:?}"
        );
        let e = space_entry(&fx, i + 1).await;
        assert_eq!((e.i, e.actor.as_str(), &e.labels), (i + 1, "admin0", &labels));
        let lsp::Body::RoleChange(c) = e.body else {
            panic!("{e:?}")
        };
        assert_eq!((c.role.as_str(), c.entry), ("group:qa", h));
        assert_eq!((c.added, c.removed), (vec!["alice".into(), "bob".into()], vec![]));
        assert_eq!(c.signers, kids);
        assert_eq!(registry_at(&fx, i + 2).await.0, Some(fx.head_of("group:agents")));
        assert_eq!(fx.entries().await, i + 4, "the recovered pair, then the op's own");
    });
}
