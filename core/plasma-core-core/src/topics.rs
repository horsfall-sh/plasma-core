// SPDX-License-Identifier: AGPL-3.0-only

//! A-304 / A-305 on the bus (step 8): the `topic_op` handlers. Every decision is made by the pure
//! rules in `plasma_core_proto::{topic_rules, topic_epoch, topic_vote, cubby, feeder, worklog}`;
//! this module owns the state those rules read and the order they run in.
//!
//! Stated limit: the book is held in memory by the `Bus` value. It is not in the stores, so a
//! restart forgets it. Persisting it is a later step; the rules and the wire do not change.
//! Bodies and cubby items are opaque bytes here: the bus never opens them.

use ciborium::Value;
use plasma_core_proto::{cubby, feeder, topic, topic_epoch as te, topic_rules as tr, topic_vote as tv, worklog};
use sha2::{Digest, Sha256};

/// A refusal: the §15 code and a short detail for the ledger.
pub type Refusal = (&'static str, String);
/// An accepted action: its result fields (key 2 of the reply) or a refusal.
pub type Done = Result<Value, Refusal>;

fn refuse(code: &'static str, detail: &str) -> Refusal {
    (code, detail.to_string())
}

fn rules(r: tr::Refuse) -> Refusal {
    (r.code(), String::new())
}

fn epoch_rules(r: te::Refuse) -> Refusal {
    (r.code(), String::new())
}

fn id16(name: &str) -> [u8; 16] {
    let h = Sha256::digest(name.as_bytes());
    let mut o = [0u8; 16];
    o.copy_from_slice(&h[..16]);
    o
}

fn ids(names: &[String]) -> Vec<[u8; 16]> {
    names.iter().map(|n| id16(n)).collect()
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn num(n: u64) -> Value {
    Value::Integer(n.into())
}

/// The request's `params` map: text keys.
struct Params(Vec<(String, Value)>);

impl Params {
    fn parse(b: &[u8]) -> Option<Params> {
        let v: Value = ciborium::from_reader(b).ok()?;
        let Value::Map(m) = v else { return None };
        let mut out = Vec::new();
        for (k, v) in m {
            let Value::Text(k) = k else { return None };
            out.push((k, v));
        }
        Some(Params(out))
    }
    fn get(&self, k: &str) -> Option<&Value> {
        self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v)
    }
    fn text(&self, k: &str) -> Option<&str> {
        match self.get(k) {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        }
    }
    fn bytes(&self, k: &str) -> Option<&[u8]> {
        match self.get(k) {
            Some(Value::Bytes(b)) => Some(b),
            _ => None,
        }
    }
    fn uint(&self, k: &str) -> Option<u64> {
        match self.get(k) {
            Some(Value::Integer(i)) => u64::try_from(*i).ok(),
            _ => None,
        }
    }
    fn texts(&self, k: &str) -> Option<Vec<String>> {
        match self.get(k) {
            None => Some(vec![]),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| match v {
                    Value::Text(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => None,
        }
    }
}

fn bad(detail: &str) -> Refusal {
    refuse("bad_request", detail)
}

struct Msg {
    seq: u64,
    from: String,
    ts: u64,
    body: Vec<u8>,
}

#[derive(Default)]
struct Proposal {
    epoch: u64,
    after: Vec<String>,
    commits: Vec<(String, [u8; 32])>,
    reveals: Vec<(String, [u8; 16])>,
    approvals: Vec<String>,
    acked: bool,
}

struct Expiry {
    posted: u64,
    clock_ts: u64,
    newest: Option<u64>,
}

struct Topic {
    key: String,
    persistent: bool,
    body_cap: u64,
    epoch: u64,
    members: Vec<String>,
    accepted: Vec<String>,
    leaves: Vec<String>,
    closed: bool,
    res: tr::Reservations,
    auditor: Option<String>,
    feeders: Vec<feeder::Feeder>,
    last_pub: u64,
    msgs: Vec<Msg>,
    proposals: Vec<Proposal>,
    recorded: Vec<(usize, String)>,
    expiry: Option<Expiry>,
}

/// One owner's cubby: ciphertext items the bus cannot open.
struct Cubby {
    owner: String,
    items: Vec<(cubby::Item, Vec<u8>)>,
}

/// All topics and cubbies of this bus value.
#[derive(Default)]
pub struct TopicBook {
    topics: Vec<Topic>,
    /// Keys of topics that expired: a post or read names them `topic_expired`; the name is not reused.
    tombs: Vec<String>,
    forks: Vec<(String, i64)>,
    cubbies: Vec<Cubby>,
    counter: u64,
    worklog_on: bool,
}

impl TopicBook {
    /// `flag` is the value of the work-log flag (`worklog::FLAG_ENV`).
    pub fn new(flag: Option<&str>) -> TopicBook {
        TopicBook {
            worklog_on: worklog::enabled(flag),
            ..TopicBook::default()
        }
    }

    fn persistent_count(&self, who: &str) -> usize {
        self.topics
            .iter()
            .filter(|t| t.persistent && !t.closed && t.members.iter().any(|m| m == who))
            .count()
    }

    fn find(&self, key: &str) -> Result<usize, Refusal> {
        if let Some(i) = self.topics.iter().position(|t| t.key == key) {
            return Ok(i);
        }
        if self.tombs.iter().any(|k| k == key) {
            return Err(rules(tr::Refuse::TopicExpired));
        }
        Err(refuse("unknown_topic", "no such topic"))
    }

    fn member(&self, key: &str, who: &str) -> Result<usize, Refusal> {
        let i = self.find(key)?;
        if !self.topics[i].members.iter().any(|m| m == who) {
            return Err(refuse("not_member", "not a member of this topic"));
        }
        Ok(i)
    }

    /// Run one action for `caller` at bus time `now`.
    pub fn run(&mut self, caller: &str, action: &str, params: &[u8], now: i64) -> Done {
        let p = Params::parse(params).ok_or_else(|| bad("params are not a map with text keys"))?;
        let now_u = now.max(0) as u64;
        match action {
            "topic_create" => self.create(caller, &p, now_u),
            "topic_reserve" => self.reserve(caller, &p, now_u),
            "topic_accept" => self.accept(caller, &p, now_u),
            "topic_post" => self.post(caller, &p, now_u),
            "topic_read" => self.read(caller, &p),
            "topic_leave" => self.leave(caller, &p),
            "topic_propose" => self.propose(caller, &p),
            "topic_vote_record" => self.vote_record(caller, &p),
            "topic_vote" => self.vote(caller, &p),
            "topic_audit_ack" => self.audit_ack(caller, &p),
            "topic_epoch" => self.epoch(caller, &p),
            "topic_fork" => self.fork(caller, &p, now),
            "topic_expire" => self.expire(caller, &p, now_u),
            "topic_dispute" => self.dispute(caller, &p),
            "topic_expire_run" => self.expire_run(caller, &p, now_u),
            "cubby_put" => self.cubby_put(caller, &p, now),
            "cubby_get" => self.cubby_get(caller, &p),
            "cubby_list" => self.cubby_list(caller, &p),
            "cubby_delete" => self.cubby_delete(caller, &p),
            _ => Err(bad("unknown topic action")),
        }
    }

    fn create(&mut self, caller: &str, p: &Params, now: u64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        if !topic::valid_key(key) {
            return Err(bad("key is not a routing key"));
        }
        let (persistent, body_cap) = if key == worklog::TOPIC_KEY {
            // the work log is the first persistent topic, behind its flag
            let Some(spec) = worklog::spec(if self.worklog_on { Some("1") } else { None }) else {
                return Err(refuse("topic_reserved", "the work-log topic is not enabled"));
            };
            (spec.class == worklog::Class::Persistent, spec.body_cap)
        } else {
            match p.text("class") {
                Some("persistent") => (true, p.uint("body_cap").unwrap_or(worklog::BODY_CAP)),
                Some("expiring") => (false, 0),
                _ => return Err(bad("class is persistent or expiring")),
            }
        };
        if self.topics.iter().any(|t| t.key == key) || self.tombs.iter().any(|k| k == key) {
            return Err(refuse("topic_taken", "the key is in use"));
        }
        if persistent {
            tr::check_persistent_cap(self.persistent_count(caller)).map_err(rules)?;
        }
        let feeders = match p.get("feeders") {
            None => vec![],
            Some(Value::Array(a)) => {
                let mut out = Vec::new();
                for v in a {
                    let Value::Map(m) = v else { return Err(bad("feeders")) };
                    let sub = Params(
                        m.iter()
                            .filter_map(|(k, v)| match k {
                                Value::Text(k) => Some((k.clone(), v.clone())),
                                _ => None,
                            })
                            .collect(),
                    );
                    let feed_id = sub.text("feed_id").ok_or_else(|| bad("feed_id"))?.to_string();
                    let mut events = Vec::new();
                    for e in sub.texts("events").ok_or_else(|| bad("events"))? {
                        events.push(feeder::Event::parse(&e).ok_or_else(|| bad("unknown feeder event"))?);
                    }
                    out.push(feeder::Feeder { feed_id, events });
                }
                out
            }
            _ => return Err(bad("feeders")),
        };
        if !feeder::check_genesis(&feeders) {
            return Err(bad("feeder genesis list"));
        }
        let auditor = p.text("auditor").map(str::to_string);
        self.topics.push(Topic {
            key: key.to_string(),
            persistent,
            body_cap,
            epoch: 1,
            members: vec![caller.to_string()],
            accepted: vec![],
            leaves: vec![],
            closed: false,
            res: tr::Reservations::default(),
            auditor,
            feeders,
            last_pub: now,
            msgs: vec![],
            proposals: vec![],
            recorded: vec![],
            expiry: None,
        });
        Ok(Value::Map(vec![(text("epoch"), num(1))]))
    }

    fn reserve(&mut self, caller: &str, p: &Params, now: u64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let invitee = p.text("invitee").ok_or_else(|| bad("invitee"))?.to_string();
        let i = self.member(key, caller)?;
        te::check_open(self.topics[i].closed).map_err(epoch_rules)?;
        if self.topics[i].persistent {
            tr::check_persistent_cap(self.persistent_count(&invitee)).map_err(rules)?;
        }
        self.counter += 1;
        let mut h = Sha256::new();
        h.update(key.as_bytes());
        h.update(caller.as_bytes());
        h.update(invitee.as_bytes());
        h.update(self.counter.to_be_bytes());
        let digest = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        let t = &mut self.topics[i];
        let founding = t.epoch == 1 && t.members.len() == 1;
        t.res
            .expect(
                tr::Reservation {
                    id,
                    holder: caller.to_string(),
                    invitee,
                    created: now,
                    founding,
                },
                now,
            )
            .map_err(rules)?;
        Ok(Value::Map(vec![(text("reservation_id"), Value::Bytes(id.to_vec()))]))
    }

    fn accept(&mut self, caller: &str, p: &Params, now: u64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let rid = p.bytes("reservation_id").ok_or_else(|| bad("reservation_id"))?;
        let Ok(rid) = <[u8; 16]>::try_from(rid) else {
            return Err(bad("reservation_id is 16 bytes"));
        };
        let i = self.find(key)?;
        if self.topics[i].persistent {
            tr::check_persistent_cap(self.persistent_count(caller)).map_err(rules)?;
        }
        let t = &mut self.topics[i];
        t.res.accept(&rid, caller, now).map_err(rules)?;
        if !t.accepted.iter().any(|a| a == caller) {
            t.accepted.push(caller.to_string());
        }
        Ok(Value::Map(vec![]))
    }

    fn post(&mut self, caller: &str, p: &Params, now: u64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let body = p.bytes("body").ok_or_else(|| bad("body"))?.to_vec();
        let ts = p.uint("ts").ok_or_else(|| bad("ts"))?;
        let i = self.member(key, caller)?;
        let t = &mut self.topics[i];
        te::check_open(t.closed).map_err(epoch_rules)?;
        if t.persistent {
            tr::check_sealed_len(body.len() as u64, t.body_cap).map_err(rules)?;
        }
        if !tr::ts_within_skew(ts, now) {
            return Err(refuse("stale_ts", "ts is outside the clock skew"));
        }
        if let Some(Value::Map(m)) = p.get("feed") {
            let sub = Params(
                m.iter()
                    .filter_map(|(k, v)| match k {
                        Value::Text(k) => Some((k.clone(), v.clone())),
                        _ => None,
                    })
                    .collect(),
            );
            let feed_id = sub.text("feed_id").unwrap_or("");
            let event = sub.text("event").unwrap_or("");
            let line = sub.text("line").unwrap_or("");
            feeder::check_received(&t.feeders, feed_id, event, line).map_err(|e| (e.code(), String::new()))?;
        }
        let seq = t.msgs.len() as u64 + 1;
        t.msgs.push(Msg {
            seq,
            from: caller.to_string(),
            ts,
            body,
        });
        if !t.persistent {
            t.last_pub = t.last_pub.max(ts);
        }
        Ok(Value::Map(vec![(text("seq"), num(seq))]))
    }

    fn read(&self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let after = p.uint("after").unwrap_or(0);
        let i = self.member(key, caller)?;
        let list = self.topics[i]
            .msgs
            .iter()
            .filter(|m| m.seq > after)
            .map(|m| {
                Value::Map(vec![
                    (text("seq"), num(m.seq)),
                    (text("from"), text(&m.from)),
                    (text("ts"), num(m.ts)),
                    (text("body"), Value::Bytes(m.body.clone())),
                ])
            })
            .collect();
        Ok(Value::Map(vec![(text("messages"), Value::Array(list))]))
    }

    fn leave(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let i = self.member(key, caller)?;
        let t = &mut self.topics[i];
        te::check_open(t.closed).map_err(epoch_rules)?;
        if !t.leaves.iter().any(|l| l == caller) {
            t.leaves.push(caller.to_string());
        }
        Ok(Value::Map(vec![]))
    }

    fn propose(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let after = p.texts("after").ok_or_else(|| bad("after"))?;
        let i = self.member(key, caller)?;
        let t = &mut self.topics[i];
        te::check_open(t.closed).map_err(epoch_rules)?;
        t.proposals.push(Proposal {
            epoch: t.epoch,
            after,
            ..Proposal::default()
        });
        Ok(Value::Map(vec![(text("proposal"), num(t.proposals.len() as u64 - 1))]))
    }

    fn proposal_index(t: &Topic, p: &Params) -> Result<usize, Refusal> {
        let n = p.uint("proposal").ok_or_else(|| bad("proposal"))? as usize;
        if n >= t.proposals.len() {
            return Err(bad("no such proposal"));
        }
        Ok(n)
    }

    fn vote_record(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let i = self.member(key, caller)?;
        let t = &mut self.topics[i];
        let n = Self::proposal_index(t, p)?;
        if !t.recorded.iter().any(|(k, w)| *k == n && w == caller) {
            t.recorded.push((n, caller.to_string()));
        }
        Ok(Value::Map(vec![]))
    }

    fn vote(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let i = self.find(key)?;
        let t = &mut self.topics[i];
        let n = Self::proposal_index(t, p)?;
        let recorded = t.recorded.iter().any(|(k, w)| *k == n && w == caller);
        te::check_vote(&ids(&t.members), &id16(caller), t.proposals[n].epoch, t.epoch, recorded)
            .map_err(epoch_rules)?;
        let prop = &mut t.proposals[n];
        match tv::mechanism(t.members.len()) {
            tv::Mechanism::AnonymousVeto => {
                if let Some(c) = p.bytes("commit") {
                    let c = <[u8; 32]>::try_from(c).map_err(|_| bad("commit is 32 bytes"))?;
                    prop.commits.retain(|(w, _)| w != caller);
                    prop.commits.push((caller.to_string(), c));
                }
                if let Some(r) = p.bytes("reveal") {
                    let r = <[u8; 16]>::try_from(r).map_err(|_| bad("reveal is 16 bytes"))?;
                    prop.reveals.retain(|(w, _)| w != caller);
                    prop.reveals.push((caller.to_string(), r));
                }
            }
            tv::Mechanism::Threshold => {
                if !prop.approvals.iter().any(|w| w == caller) {
                    prop.approvals.push(caller.to_string());
                }
            }
        }
        Ok(Value::Map(vec![]))
    }

    fn audit_ack(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let i = self.find(key)?;
        let t = &mut self.topics[i];
        if t.auditor.as_deref() != Some(caller) {
            return Err(refuse("acl_denied", "only the topic's auditor acknowledges"));
        }
        let n = Self::proposal_index(t, p)?;
        t.proposals[n].acked = true;
        Ok(Value::Map(vec![]))
    }

    /// What the cited approval artifact amounts to for this change.
    fn proof(t: &Topic, cited: Option<usize>, after: &[String]) -> te::Proof {
        let Some(n) = cited.filter(|n| *n < t.proposals.len()) else {
            return te::Proof::Missing;
        };
        let prop = &t.proposals[n];
        let mut a = prop.after.clone();
        let mut b = after.to_vec();
        a.sort();
        b.sort();
        if prop.epoch != t.epoch || a != b {
            return te::Proof::Invalid;
        }
        match tv::mechanism(t.members.len()) {
            tv::Mechanism::AnonymousVeto => {
                let posts: Vec<tv::VetoPosts> = t
                    .members
                    .iter()
                    .map(|m| tv::VetoPosts {
                        commit: prop.commits.iter().find(|(w, _)| w == m).map(|(_, c)| *c),
                        reveal: prop.reveals.iter().find(|(w, _)| w == m).map(|(_, r)| *r),
                    })
                    .collect();
                if posts.iter().any(|v| v.commit.is_none() || v.reveal.is_none()) {
                    te::Proof::Incomplete
                } else if tv::veto_tally(&posts) == tv::Tally::Approved {
                    te::Proof::Valid
                } else {
                    te::Proof::Invalid
                }
            }
            tv::Mechanism::Threshold => {
                let distinct = t.members.iter().filter(|m| prop.approvals.contains(m)).count();
                if tv::threshold_tally(distinct, t.members.len(), te::MIN_MEMBERS) == tv::Tally::Approved {
                    te::Proof::Valid
                } else {
                    te::Proof::Incomplete
                }
            }
        }
    }

    fn epoch(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let n = p.uint("n").ok_or_else(|| bad("n"))?;
        let after = p.texts("after").ok_or_else(|| bad("after"))?;
        let cited = p.uint("proposal").map(|n| n as usize);
        let i = self.member(key, caller)?;
        let t = &mut self.topics[i];
        te::check_open(t.closed).map_err(epoch_rules)?;
        te::check_epoch_number(t.epoch, n).map_err(epoch_rules)?;
        for m in &after {
            if !t.members.contains(m) && !t.accepted.contains(m) {
                return Err(refuse("not_accepted", "an added identity has not accepted"));
            }
        }
        let proof = Self::proof(t, cited, &after);
        let acked = t.auditor.is_none() || cited.is_some_and(|n| t.proposals.get(n).is_some_and(|x| x.acked));
        let out = te::check_epoch_change(&ids(&t.members), &ids(&after), &ids(&t.leaves), proof, acked)
            .map_err(epoch_rules)?;
        t.accepted.retain(|a| !after.contains(a));
        t.leaves.retain(|l| after.contains(l));
        t.members = after;
        t.epoch = n;
        if out == te::Outcome::Closes {
            t.closed = true;
        }
        Ok(Value::Map(vec![
            (text("epoch"), num(n)),
            (text("closed"), Value::Bool(t.closed)),
        ]))
    }

    fn fork(&mut self, caller: &str, p: &Params, now: i64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let new_key = p.text("new_key").ok_or_else(|| bad("new_key"))?;
        let i = self.member(key, caller)?;
        te::check_open(self.topics[i].closed).map_err(epoch_rules)?;
        let recent: Vec<i64> = self
            .forks
            .iter()
            .filter(|(w, _)| w == caller)
            .map(|(_, t)| *t)
            .collect();
        te::check_fork(&recent, now).map_err(epoch_rules)?;
        if !topic::valid_key(new_key) {
            return Err(bad("new_key is not a routing key"));
        }
        if self.topics.iter().any(|t| t.key == new_key) || self.tombs.iter().any(|k| k == new_key) {
            return Err(refuse("topic_taken", "the key is in use"));
        }
        let src = &self.topics[i];
        let (persistent, body_cap, auditor) = (src.persistent, src.body_cap, src.auditor.clone());
        if persistent {
            tr::check_persistent_cap(self.persistent_count(caller)).map_err(rules)?;
        }
        self.forks.push((caller.to_string(), now));
        // a feeder cannot be added after creation, and a fork is not a creation of one
        self.topics.push(Topic {
            key: new_key.to_string(),
            persistent,
            body_cap,
            epoch: 1,
            members: vec![caller.to_string()],
            accepted: vec![],
            leaves: vec![],
            closed: false,
            res: tr::Reservations::default(),
            auditor,
            feeders: vec![],
            last_pub: now.max(0) as u64,
            msgs: vec![],
            proposals: vec![],
            recorded: vec![],
            expiry: None,
        });
        Ok(Value::Map(vec![(text("epoch"), num(1))]))
    }

    fn expire(&mut self, caller: &str, p: &Params, now: u64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let i = self.member(key, caller)?;
        let t = &mut self.topics[i];
        if t.persistent {
            return Err(bad("a persistent topic does not expire"));
        }
        if t.expiry.is_some() || !tr::expiry_due(t.last_pub, now) {
            return Err(refuse("conflict", "expiry is not due, or already posted"));
        }
        t.expiry = Some(Expiry {
            posted: now,
            clock_ts: t.last_pub,
            newest: None,
        });
        Ok(Value::Map(vec![]))
    }

    fn dispute(&mut self, caller: &str, p: &Params) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let newest = p.uint("newest_ts").ok_or_else(|| bad("newest_ts"))?;
        let i = self.member(key, caller)?;
        let Some(e) = self.topics[i].expiry.as_mut() else {
            return Err(refuse("conflict", "no expiry is posted"));
        };
        e.newest = Some(e.newest.map_or(newest, |o| o.max(newest)));
        Ok(Value::Map(vec![]))
    }

    fn expire_run(&mut self, caller: &str, p: &Params, now: u64) -> Done {
        let key = p.text("key").ok_or_else(|| bad("key"))?;
        let i = self.member(key, caller)?;
        let Some(e) = self.topics[i].expiry.as_ref() else {
            return Err(refuse("conflict", "no expiry is posted"));
        };
        match tr::expiry_state(e.posted, now, e.clock_ts, e.newest) {
            tr::ExpiryState::Grace => Err(refuse("conflict", "the grace has not passed")),
            tr::ExpiryState::Disputed => {
                self.topics[i].expiry = None;
                Err(rules(tr::Refuse::ExpiryDisputed))
            }
            tr::ExpiryState::Delete => {
                let gone = self.topics.remove(i);
                self.tombs.push(gone.key);
                Ok(Value::Map(vec![(text("deleted"), Value::Bool(true))]))
            }
        }
    }

    // ---- the cubby (A-305): keyed by the caller ----

    fn cubby_of(&mut self, owner: &str) -> usize {
        if let Some(i) = self.cubbies.iter().position(|c| c.owner == owner) {
            return i;
        }
        self.cubbies.push(Cubby {
            owner: owner.to_string(),
            items: vec![],
        });
        self.cubbies.len() - 1
    }

    /// The cubby the request names: the caller's own, unless it names another owner.
    fn cubby_check(&mut self, caller: &str, p: &Params) -> Result<usize, Refusal> {
        let owner = p.text("owner").unwrap_or(caller);
        cubby::check_owner(&id16(owner), &id16(caller), true).map_err(|e| (e.code(), String::new()))?;
        Ok(self.cubby_of(owner))
    }

    fn item_id(p: &Params) -> Result<[u8; 16], Refusal> {
        let id = p.bytes("id").ok_or_else(|| bad("id"))?;
        <[u8; 16]>::try_from(id).map_err(|_| bad("id is 16 bytes"))
    }

    fn cubby_put(&mut self, caller: &str, p: &Params, now: i64) -> Done {
        let c = self.cubby_check(caller, p)?;
        let id = Self::item_id(p)?;
        let body = p.bytes("body").ok_or_else(|| bad("body"))?.to_vec();
        let items: Vec<cubby::Item> = self.cubbies[c].items.iter().map(|(i, _)| *i).collect();
        cubby::check_put(&items, &id, body.len() as u64).map_err(|e| (e.code(), String::new()))?;
        let it = cubby::Item {
            id,
            size: body.len() as u64,
            ts: now,
        };
        let list = &mut self.cubbies[c].items;
        list.retain(|(i, _)| i.id != id);
        list.push((it, body));
        Ok(Value::Map(vec![]))
    }

    fn cubby_get(&mut self, caller: &str, p: &Params) -> Done {
        let c = self.cubby_check(caller, p)?;
        let id = Self::item_id(p)?;
        match self.cubbies[c].items.iter().find(|(i, _)| i.id == id) {
            Some((_, b)) => Ok(Value::Map(vec![(text("body"), Value::Bytes(b.clone()))])),
            None => Err(refuse("unknown_topic", "no such cubby item")),
        }
    }

    fn cubby_list(&mut self, caller: &str, p: &Params) -> Done {
        let c = self.cubby_check(caller, p)?;
        let items: Vec<cubby::Item> = self.cubbies[c].items.iter().map(|(i, _)| *i).collect();
        let list = cubby::list_order(&items)
            .into_iter()
            .map(|i| {
                Value::Map(vec![
                    (text("id"), Value::Bytes(i.id.to_vec())),
                    (text("size"), num(i.size)),
                    (text("ts"), num(i.ts.max(0) as u64)),
                ])
            })
            .collect();
        Ok(Value::Map(vec![(text("items"), Value::Array(list))]))
    }

    fn cubby_delete(&mut self, caller: &str, p: &Params) -> Done {
        let c = self.cubby_check(caller, p)?;
        let id = Self::item_id(p)?;
        self.cubbies[c].items.retain(|(i, _)| i.id != id);
        Ok(Value::Map(vec![]))
    }
}
