// SPDX-License-Identifier: AGPL-3.0-only

//! A-304 / A-305 on the bus (step 8): the `topic_op` handlers. Every decision is made by the pure
//! rules in `plasma_core_proto::{topic_rules, topic_epoch, topic_vote, cubby, feeder, worklog}`;
//! this module owns the state those rules read and the order they run in.
//!
//! The state is in the queue store, not in the `Bus` value: a served bus is built once per
//! request. [`slots`] names the rows an action reads, [`step`] decides over them and returns the
//! rows to write. A step has no side effect, so the bus runs it twice: once to know the answer it
//! puts in the ledger, and once inside the store transaction that writes.
//!
//! Rows: `book` (every topic's metadata), `log/<key>` (the sizes of the kept messages),
//! `log/<key>/<seq>` (one message), `cubby/<owner>` (one cubby's index), `cubby/<owner>/<id>` (one
//! item). A row that does not decode refuses the action; it is never read as empty.
//! Bodies and cubby items are opaque bytes here: the bus never opens them.

use ciborium::Value;
use plasma_core_proto::{cubby, feeder, topic, topic_epoch as te, topic_rules as tr, topic_vote as tv, worklog};
use plasma_core_store::TopicWrites;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

/// The most characters a persistent topic's posts may be sealed for, whatever its creator asks.
pub const BODY_CAP_MAX: u64 = 2000;
/// The longest identity name an action may add to a topic.
pub const NAME_MAX: usize = 128;
/// The most members of a topic, and the most identities waiting to join one.
pub const MEMBERS_MAX: usize = 64;
/// The most topics in the book that one identity created, of any class, open or closed.
pub const TOPICS_PER_CREATOR_MAX: usize = 32;
/// The most proposals one member may open in one epoch.
pub const PROPOSALS_PER_MEMBER_MAX: usize = 4;
/// The most feeders of a topic.
pub const FEEDERS_MAX: usize = 16;
/// A topic keeps its newest messages, up to this many and [`LOG_BYTES_MAX`].
pub const LOG_MESSAGES_MAX: usize = 1000;
/// See [`LOG_MESSAGES_MAX`].
pub const LOG_BYTES_MAX: u64 = 16 * 1024 * 1024;
/// One `topic_read` answers at most this many messages and [`READ_BYTES_MAX`] (at least one).
pub const READ_MESSAGES_MAX: usize = 32;
/// See [`READ_MESSAGES_MAX`].
pub const READ_BYTES_MAX: u64 = 512 * 1024;
/// How many names of deleted topics are remembered; the oldest is forgotten first.
pub const TOMBS_MAX: usize = 1024;
/// How long a closed expiring topic stays readable before a create or fork sweeps it.
pub const CLOSED_KEEP_SECS: u64 = 7 * 24 * 3600;
/// The most closed topics one create or fork sweeps.
const SWEEP_MAX: usize = 4;

const BOOK: &str = "book";

/// A refusal: the §15 code and a short detail for the ledger.
pub type Refusal = (&'static str, String);
/// An accepted action: its result fields (key 2 of the reply) or a refusal.
pub type Done = Result<Value, Refusal>;

/// What the bus knows and the rows do not.
#[derive(Debug, Clone, Copy)]
pub struct Env {
    /// The work-log flag is on ([`worklog_on`]).
    pub worklog_on: bool,
    /// The auditor the request names is enrolled, or it names none ([`auditor`]).
    pub auditor_ok: bool,
}

/// One decided action.
#[derive(Debug)]
pub struct Step {
    pub done: Done,
    /// The rows to write. Empty on a refusal, except `expiry_disputed`, which voids the expiry.
    pub writes: TopicWrites,
    /// `topic_read`: the message rows of the page, for [`with_messages`].
    pub fetch: Vec<String>,
    /// A cubby action: what its ledger entry records.
    pub entry: Option<cubby::LedgerEntry>,
}

/// The work-log flag as `var` (an environment lookup) gives it.
pub fn worklog_on(var: impl Fn(&str) -> Option<String>) -> bool {
    worklog::enabled(var(worklog::FLAG_ENV).as_deref())
}

/// The auditor a `topic_create` names.
pub fn auditor(action: &str, params: &[u8]) -> Option<String> {
    let p = Params::parse(params).filter(|_| action == "topic_create")?;
    p.text("auditor").map(str::to_string)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn log_slot(key: &str) -> String {
    format!("log/{key}")
}

fn msg_slot(key: &str, seq: u64) -> String {
    format!("log/{key}/{seq}")
}

fn cubby_slot(owner: &str) -> String {
    format!("cubby/{}", hex(&id16(owner)))
}

fn item_slot(owner: &str, id: &[u8; 16]) -> String {
    format!("cubby/{}/{}", hex(&id16(owner)), hex(id))
}

/// The rows [`step`] needs for this action, in the order it expects them.
pub fn slots(caller: &str, action: &str, params: &[u8]) -> Vec<String> {
    let p = Params::parse(params).unwrap_or(Params(vec![]));
    match action {
        // the caller's own: a request naming another owner is refused before a row is read
        "cubby_get" => std::iter::once(cubby_slot(caller))
            .chain(item_id(&p).ok().map(|id| item_slot(caller, &id)))
            .collect(),
        a if a.starts_with("cubby_") => vec![cubby_slot(caller)],
        "topic_post" | "topic_read" => std::iter::once(BOOK.to_string())
            .chain(p.text("key").filter(|k| topic::valid_key(k)).map(log_slot))
            .collect(),
        _ => vec![BOOK.to_string()],
    }
}

/// Decide one action of `caller` at bus time `now` over the rows of [`slots`]. `Err` is a row that
/// does not decode: nothing can be decided, and nothing is written.
pub fn step(
    env: Env,
    caller: &str,
    action: &str,
    params: &[u8],
    now: i64,
    rows: &[Option<Vec<u8>>],
) -> Result<Step, String> {
    let mut out = Step {
        done: Err(bad("params are not a map with text keys")),
        writes: vec![],
        fetch: vec![],
        entry: None,
    };
    let Some(p) = Params::parse(params) else {
        return Ok(out);
    };
    let row = |i: usize| rows.get(i).and_then(Option::as_deref);
    if action.starts_with("cubby_") {
        let mut index: Vec<cubby::Item> = decode(row(0), "cubby index")?;
        out.done = cubby_run(
            &mut index,
            caller,
            action,
            &p,
            now,
            row(1),
            &mut out.writes,
            &mut out.entry,
        );
        if !out.writes.is_empty() {
            out.writes.push((cubby_slot(caller), Some(encode(&index)?)));
        }
        return Ok(out);
    }
    let mut book: Book = decode(row(0), "topic book")?;
    let c = Ctx {
        env,
        caller,
        p: &p,
        now: now.max(0) as u64,
    };
    match action {
        "topic_read" => {
            let sizes: Vec<u32> = decode(row(1), "topic log")?;
            out.done = book.read(&c, &sizes, &mut out.fetch);
            return Ok(out);
        }
        "topic_post" => {
            let mut sizes: Vec<u32> = decode(row(1), "topic log")?;
            out.done = book.post(&c, &mut sizes, &mut out.writes);
        }
        "topic_create" => out.done = book.create(&c, &mut out.writes),
        "topic_reserve" => out.done = book.reserve(&c),
        "topic_accept" => out.done = book.accept(&c),
        "topic_leave" => out.done = book.leave(&c),
        "topic_propose" => out.done = book.propose(&c),
        "topic_vote_record" => out.done = book.vote_record(&c),
        "topic_vote" => out.done = book.vote(&c),
        "topic_audit_ack" => out.done = book.audit_ack(&c),
        "topic_epoch" => out.done = book.epoch(&c),
        "topic_fork" => out.done = book.fork(&c, &mut out.writes),
        "topic_expire" => out.done = book.expire(&c),
        "topic_dispute" => out.done = book.dispute(&c),
        "topic_expire_run" => out.done = book.expire_run(&c, &mut out.writes),
        _ => out.done = Err(bad("unknown topic action")),
    }
    let disputed = tr::Refuse::ExpiryDisputed.code();
    match &out.done {
        Err((code, _)) if *code != disputed => out.writes.clear(),
        _ => out.writes.push((BOOK.to_string(), Some(encode(&book)?))),
    }
    Ok(out)
}

/// The `topic_read` reply: `fields` of its step, and the message rows it asked for. A row dropped
/// from the log since is left out.
pub fn with_messages(fields: Value, rows: &[Option<Vec<u8>>]) -> Result<Value, String> {
    let mut list = Vec::new();
    for r in rows.iter().flatten() {
        list.push(ciborium::from_reader::<Value, _>(r.as_slice()).map_err(|_| unreadable("topic message"))?);
    }
    let mut out = vec![(text("messages"), Value::Array(list))];
    if let Value::Map(m) = fields {
        out.extend(m);
    }
    Ok(Value::Map(out))
}

fn unreadable(what: &str) -> String {
    format!("the {what} row does not decode")
}

fn decode<T: DeserializeOwned + Default>(row: Option<&[u8]>, what: &str) -> Result<T, String> {
    match row {
        None => Ok(T::default()),
        Some(b) => ciborium::from_reader(b).map_err(|_| unreadable(what)),
    }
}

fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    ciborium::into_writer(v, &mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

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
    tv::member_id(name)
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
        Params::of(&ciborium::from_reader(b).ok()?)
    }
    fn of(v: &Value) -> Option<Params> {
        let Value::Map(m) = v else { return None };
        m.iter()
            .map(|(k, v)| match k {
                Value::Text(k) => Some((k.clone(), v.clone())),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .map(Params)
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

/// The request as every handler reads it.
struct Ctx<'a> {
    env: Env,
    caller: &'a str,
    p: &'a Params,
    now: u64,
}

impl Ctx<'_> {
    fn key(&self) -> Result<&str, Refusal> {
        self.p.text("key").ok_or_else(|| bad("key"))
    }
    /// The `after` member list: bounded, and each name once. A name given twice would be counted
    /// twice by the member floor and by the vote.
    fn after(&self) -> Result<Vec<String>, Refusal> {
        let after = self.p.texts("after").ok_or_else(|| bad("after"))?;
        if after.len() > MEMBERS_MAX || after.iter().any(|n| !valid_name(n)) {
            return Err(bad("after: too many members, or a name out of bounds"));
        }
        if after.iter().enumerate().any(|(i, n)| after[..i].contains(n)) {
            return Err(bad("after names a member twice"));
        }
        Ok(after)
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= NAME_MAX
}

#[derive(Serialize, Deserialize)]
struct Proposal {
    /// Never reused within a topic; the index the wire calls `proposal`.
    id: u64,
    by: String,
    epoch: u64,
    after: Vec<String>,
    recorded: Vec<String>,
    commits: Vec<(String, [u8; 32])>,
    reveals: Vec<(String, [u8; 16])>,
    approvals: Vec<String>,
    acked: bool,
}

impl Proposal {
    fn hash(&self, topic: &str) -> [u8; 32] {
        tv::proposal_hash(topic, self.id, self.epoch, &self.after)
    }
}

#[derive(Serialize, Deserialize)]
struct Expiry {
    posted: u64,
    clock_ts: u64,
    newest: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Topic {
    key: String,
    creator: String,
    persistent: bool,
    body_cap: u64,
    epoch: u64,
    members: Vec<String>,
    accepted: Vec<String>,
    leaves: Vec<String>,
    closed_at: Option<u64>,
    res: tr::Reservations,
    auditor: Option<String>,
    feeders: Vec<feeder::Feeder>,
    last_pub: u64,
    /// The kept messages are `first..next`.
    first: u64,
    next: u64,
    /// The open proposals of this epoch. An epoch change drops them.
    proposals: Vec<Proposal>,
    next_proposal: u64,
    expiry: Option<Expiry>,
}

impl Topic {
    fn check_open(&self) -> Result<(), Refusal> {
        te::check_open(self.closed_at.is_some()).map_err(epoch_rules)
    }

    /// The open proposal the request names. One an epoch change dropped is `stale_epoch`.
    fn proposal(&mut self, p: &Params) -> Result<&mut Proposal, Refusal> {
        let n = p.uint("proposal").ok_or_else(|| bad("proposal"))?;
        if n >= self.next_proposal {
            return Err(bad("no such proposal"));
        }
        self.proposals
            .iter_mut()
            .find(|x| x.id == n)
            .ok_or_else(|| refuse("stale_epoch", "the proposal was made in an earlier epoch"))
    }

    /// What the cited approval artifact amounts to for this change.
    fn proof(&self, cited: Option<u64>, after: &[String]) -> te::Proof {
        let Some(n) = cited.filter(|n| *n < self.next_proposal) else {
            return te::Proof::Missing;
        };
        let Some(prop) = self.proposals.iter().find(|x| x.id == n) else {
            return te::Proof::Invalid;
        };
        let mut a = prop.after.clone();
        let mut b = after.to_vec();
        a.sort();
        b.sort();
        if prop.epoch != self.epoch || a != b {
            return te::Proof::Invalid;
        }
        match tv::mechanism(self.members.len()) {
            tv::Mechanism::AnonymousVeto => {
                let posts: Vec<tv::VetoPosts> = self
                    .members
                    .iter()
                    .map(|m| tv::VetoPosts {
                        voter: id16(m),
                        commit: prop.commits.iter().find(|(w, _)| w == m).map(|(_, c)| *c),
                        reveal: prop.reveals.iter().find(|(w, _)| w == m).map(|(_, r)| *r),
                    })
                    .collect();
                if posts.iter().any(|v| v.commit.is_none() || v.reveal.is_none()) {
                    te::Proof::Incomplete
                } else if tv::veto_tally(&self.key, &prop.hash(&self.key), &posts) == tv::Tally::Approved {
                    te::Proof::Valid
                } else {
                    te::Proof::Invalid
                }
            }
            tv::Mechanism::Threshold => {
                let distinct = self.members.iter().filter(|m| prop.approvals.contains(m)).count();
                if tv::threshold_tally(distinct, self.members.len(), te::MIN_MEMBERS) == tv::Tally::Approved {
                    te::Proof::Valid
                } else {
                    te::Proof::Incomplete
                }
            }
        }
    }
}

/// One member's post in the veto (design D5). Each phase takes one post per voter, and no reveal
/// is taken before every member's commit is in, so nobody chooses a value after seeing another's.
/// A commit names its voter, and one equal to another voter's is refused, so nobody can pass off
/// another's value as its own. Sending the same post again changes nothing.
fn veto_post(topic: &str, prop: &mut Proposal, members: &[String], who: &str, p: &Params) -> Result<(), Refusal> {
    let commit = match p.get("commit") {
        None => None,
        Some(_) => Some(
            p.bytes("commit")
                .and_then(|c| <[u8; 32]>::try_from(c).ok())
                .ok_or_else(|| bad("commit is 32 bytes"))?,
        ),
    };
    let reveal = match p.get("reveal") {
        None => None,
        Some(_) => Some(
            p.bytes("reveal")
                .and_then(|r| <[u8; 16]>::try_from(r).ok())
                .ok_or_else(|| bad("reveal is 16 bytes"))?,
        ),
    };
    if commit.is_none() && reveal.is_none() {
        return Err(bad("a vote carries a commit or a reveal"));
    }
    if let Some(c) = commit {
        let old = prop.commits.iter().find(|(w, _)| w == who).map(|(_, x)| *x);
        match old {
            Some(old) if old != c => return Err(refuse("conflict", "this voter has already committed")),
            Some(_) => {}
            None if prop.commits.iter().any(|(_, x)| *x == c) => {
                return Err(refuse("conflict", "the commit is another voter's"));
            }
            None => prop.commits.push((who.to_string(), c)),
        }
    }
    if let Some(r) = reveal {
        let Some((_, own)) = prop.commits.iter().find(|(w, _)| w == who) else {
            return Err(refuse("conflict", "a reveal needs this voter's commit first"));
        };
        // also refuses a second, different reveal: it cannot match the one commit
        if tv::veto_commit(topic, &prop.hash(topic), &id16(who), &r) != *own {
            return Err(bad("the reveal does not match the commit"));
        }
        if members.iter().any(|m| !prop.commits.iter().any(|(w, _)| w == m)) {
            return Err(refuse("conflict", "a member has not committed yet"));
        }
        if !prop.reveals.iter().any(|(w, _)| w == who) {
            prop.reveals.push((who.to_string(), r));
        }
    }
    Ok(())
}

/// The feeder list of a `topic_create`.
fn genesis(p: &Params) -> Result<Vec<feeder::Feeder>, Refusal> {
    let list = match p.get("feeders") {
        None => return Ok(vec![]),
        Some(Value::Array(a)) if a.len() <= FEEDERS_MAX => a,
        _ => return Err(bad("feeders")),
    };
    let mut out = Vec::new();
    for v in list {
        let sub = Params::of(v).ok_or_else(|| bad("feeders"))?;
        let feed_id = sub.text("feed_id").ok_or_else(|| bad("feed_id"))?.to_string();
        let mut events = Vec::new();
        for e in sub.texts("events").ok_or_else(|| bad("events"))? {
            events.push(feeder::Event::parse(&e).ok_or_else(|| bad("unknown feeder event"))?);
        }
        out.push(feeder::Feeder { feed_id, events });
    }
    if !feeder::check_genesis(&out) {
        return Err(bad("feeder genesis list"));
    }
    Ok(out)
}

/// What a create and a fork decide about the topic they add.
struct NewTopic {
    key: String,
    persistent: bool,
    body_cap: u64,
    auditor: Option<String>,
    feeders: Vec<feeder::Feeder>,
}

/// Every topic of the bus: the `book` row.
#[derive(Default, Serialize, Deserialize)]
struct Book {
    topics: Vec<Topic>,
    /// Keys of deleted topics: a post or read names them `topic_expired`; the name is not reused
    /// while it is remembered ([`TOMBS_MAX`]).
    tombs: Vec<String>,
    /// Who forked and when, within the fork window.
    forks: Vec<(String, i64)>,
    counter: u64,
}

impl Book {
    fn persistent_count(&self, who: &str) -> usize {
        self.topics
            .iter()
            .filter(|t| t.persistent && t.closed_at.is_none() && t.members.iter().any(|m| m == who))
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

    /// Delete topic `i` and its rows, and remember its name.
    fn delete(&mut self, i: usize, writes: &mut TopicWrites) {
        let gone = self.topics.remove(i);
        writes.push((log_slot(&gone.key), None));
        writes.extend((gone.first..gone.next).map(|s| (msg_slot(&gone.key, s), None)));
        self.tombs.push(gone.key);
        let over = self.tombs.len().saturating_sub(TOMBS_MAX);
        self.tombs.drain(..over);
    }

    /// Add a topic with the caller as its one member.
    fn add(&mut self, c: &Ctx<'_>, new: NewTopic, writes: &mut TopicWrites) -> Done {
        for _ in 0..SWEEP_MAX {
            let old = self.topics.iter().position(|t| {
                !t.persistent
                    && t.closed_at
                        .is_some_and(|at| c.now >= at.saturating_add(CLOSED_KEEP_SECS))
            });
            let Some(i) = old else { break };
            self.delete(i, writes);
        }
        if self.topics.iter().any(|t| t.key == new.key) || self.tombs.contains(&new.key) {
            return Err(refuse("topic_taken", "the key is in use"));
        }
        if new.persistent {
            tr::check_persistent_cap(self.persistent_count(c.caller)).map_err(rules)?;
        }
        if self.topics.iter().filter(|t| t.creator == c.caller).count() >= TOPICS_PER_CREATOR_MAX {
            return Err(refuse("conflict", "the caller has created too many topics"));
        }
        let mut reply = vec![(text("epoch"), num(1))];
        if new.persistent {
            reply.push((text("body_cap"), num(new.body_cap)));
        }
        self.topics.push(Topic {
            key: new.key,
            creator: c.caller.to_string(),
            persistent: new.persistent,
            body_cap: new.body_cap,
            epoch: 1,
            members: vec![c.caller.to_string()],
            accepted: vec![],
            leaves: vec![],
            closed_at: None,
            res: tr::Reservations::default(),
            auditor: new.auditor,
            feeders: new.feeders,
            last_pub: c.now,
            first: 1,
            next: 1,
            proposals: vec![],
            next_proposal: 0,
            expiry: None,
        });
        Ok(Value::Map(reply))
    }

    fn create(&mut self, c: &Ctx<'_>, writes: &mut TopicWrites) -> Done {
        let key = c.key()?;
        if !topic::valid_key(key) {
            return Err(bad("key is not a routing key"));
        }
        let (persistent, body_cap) = if key == worklog::TOPIC_KEY {
            // the work log is the first persistent topic, behind its flag
            let Some(spec) = worklog::spec(if c.env.worklog_on { Some("1") } else { None }) else {
                return Err(refuse("topic_reserved", "the work-log topic is not enabled"));
            };
            (spec.class == worklog::Class::Persistent, spec.body_cap)
        } else {
            match c.p.text("class") {
                Some("persistent") => {
                    let asked = c.p.uint("body_cap").unwrap_or(worklog::BODY_CAP);
                    (true, asked.clamp(1, BODY_CAP_MAX))
                }
                Some("expiring") => (false, 0),
                _ => return Err(bad("class is persistent or expiring")),
            }
        };
        let auditor = c.p.text("auditor").map(str::to_string);
        if auditor.is_some() && !c.env.auditor_ok {
            return Err(bad("the auditor is not enrolled"));
        }
        let new = NewTopic {
            key: key.to_string(),
            persistent,
            body_cap,
            auditor,
            feeders: genesis(c.p)?,
        };
        self.add(c, new, writes)
    }

    fn fork(&mut self, c: &Ctx<'_>, writes: &mut TopicWrites) -> Done {
        let new_key = c.p.text("new_key").ok_or_else(|| bad("new_key"))?;
        let i = self.member(c.key()?, c.caller)?;
        self.topics[i].check_open()?;
        let now = c.now as i64;
        self.forks
            .retain(|(_, t)| now.saturating_sub(*t) < te::FORK_WINDOW_SECS);
        let recent: Vec<i64> = self
            .forks
            .iter()
            .filter(|(w, _)| w == c.caller)
            .map(|(_, t)| *t)
            .collect();
        te::check_fork(&recent, now).map_err(epoch_rules)?;
        if !topic::valid_key(new_key) {
            return Err(bad("new_key is not a routing key"));
        }
        if new_key == worklog::TOPIC_KEY {
            return Err(refuse("topic_reserved", "the work-log topic is created, never forked"));
        }
        let src = &self.topics[i];
        let new = NewTopic {
            key: new_key.to_string(),
            persistent: src.persistent,
            body_cap: src.body_cap,
            auditor: src.auditor.clone(),
            // a feeder cannot be added after creation, and a fork is not a creation of one
            feeders: vec![],
        };
        self.forks.push((c.caller.to_string(), now));
        self.add(c, new, writes)
    }

    fn reserve(&mut self, c: &Ctx<'_>) -> Done {
        let key = c.key()?;
        let invitee = c.p.text("invitee").ok_or_else(|| bad("invitee"))?.to_string();
        let i = self.member(key, c.caller)?;
        self.topics[i].check_open()?;
        if !valid_name(&invitee) {
            return Err(bad("invitee: name out of bounds"));
        }
        if self.topics[i].persistent {
            tr::check_persistent_cap(self.persistent_count(&invitee)).map_err(rules)?;
        }
        self.counter += 1;
        let mut h = Sha256::new();
        h.update(key.as_bytes());
        h.update(c.caller.as_bytes());
        h.update(invitee.as_bytes());
        h.update(self.counter.to_be_bytes());
        let digest = h.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        let t = &mut self.topics[i];
        let founding = t.epoch == 1 && t.members.len() == 1;
        let held = tr::Reservation {
            id,
            holder: c.caller.to_string(),
            invitee,
            created: c.now,
            founding,
        };
        t.res.expect(held, c.now).map_err(rules)?;
        Ok(Value::Map(vec![(text("reservation_id"), Value::Bytes(id.to_vec()))]))
    }

    fn accept(&mut self, c: &Ctx<'_>) -> Done {
        let key = c.key()?;
        let rid = c.p.bytes("reservation_id").ok_or_else(|| bad("reservation_id"))?;
        let Ok(rid) = <[u8; 16]>::try_from(rid) else {
            return Err(bad("reservation_id is 16 bytes"));
        };
        let i = self.find(key)?;
        if self.topics[i].persistent {
            tr::check_persistent_cap(self.persistent_count(c.caller)).map_err(rules)?;
        }
        let t = &mut self.topics[i];
        t.res.accept(&rid, c.caller, c.now).map_err(rules)?;
        if !t.accepted.iter().any(|a| a == c.caller) {
            if t.accepted.len() >= MEMBERS_MAX {
                return Err(refuse("conflict", "too many identities wait to join"));
            }
            t.accepted.push(c.caller.to_string());
        }
        Ok(Value::Map(vec![]))
    }

    fn post(&mut self, c: &Ctx<'_>, sizes: &mut Vec<u32>, writes: &mut TopicWrites) -> Done {
        let key = c.key()?;
        let body = c.p.bytes("body").ok_or_else(|| bad("body"))?;
        let ts = c.p.uint("ts").ok_or_else(|| bad("ts"))?;
        let i = self.member(key, c.caller)?;
        let t = &mut self.topics[i];
        t.check_open()?;
        if t.persistent {
            tr::check_sealed_len(body.len() as u64, t.body_cap).map_err(rules)?;
        }
        if !tr::ts_within_skew(ts, c.now) {
            return Err(refuse("stale_ts", "ts is outside the clock skew"));
        }
        if let Some(v) = c.p.get("feed") {
            let sub = Params::of(v).ok_or_else(|| bad("feed is not a map with text keys"))?;
            let feed_id = sub.text("feed_id").unwrap_or("");
            let event = sub.text("event").unwrap_or("");
            let line = sub.text("line").unwrap_or("");
            feeder::check_received(&t.feeders, feed_id, event, line).map_err(|e| (e.code(), String::new()))?;
        }
        let seq = t.next;
        let msg = Value::Map(vec![
            (text("seq"), num(seq)),
            (text("from"), text(c.caller)),
            (text("ts"), num(ts)),
            (text("body"), Value::Bytes(body.to_vec())),
        ]);
        let row = encode(&msg).map_err(|_| bad("body"))?;
        sizes.push(u32::try_from(row.len()).unwrap_or(u32::MAX));
        writes.push((msg_slot(key, seq), Some(row)));
        t.next += 1;
        let mut total: u64 = sizes.iter().map(|s| u64::from(*s)).sum();
        let mut gone = 0;
        while sizes.len() - gone > 1 && (sizes.len() - gone > LOG_MESSAGES_MAX || total > LOG_BYTES_MAX) {
            total -= u64::from(sizes[gone]);
            writes.push((msg_slot(key, t.first), None));
            t.first += 1;
            gone += 1;
        }
        sizes.drain(..gone);
        writes.push((log_slot(key), Some(encode(sizes).map_err(|_| bad("body"))?)));
        if !t.persistent {
            t.last_pub = t.last_pub.max(ts);
            // D13 step 2: a publish during the grace voids the posted expiry
            t.expiry = None;
        }
        Ok(Value::Map(vec![(text("seq"), num(seq))]))
    }

    fn read(&self, c: &Ctx<'_>, sizes: &[u32], fetch: &mut Vec<String>) -> Done {
        let key = c.key()?;
        let after = c.p.uint("after").unwrap_or(0);
        let t = &self.topics[self.member(key, c.caller)?];
        let mut bytes = 0u64;
        let mut more = false;
        for (seq, size) in (t.first..t.next).zip(sizes).filter(|(s, _)| *s > after) {
            bytes = bytes.saturating_add(u64::from(*size));
            if !fetch.is_empty() && (fetch.len() >= READ_MESSAGES_MAX || bytes > READ_BYTES_MAX) {
                more = true;
                break;
            }
            fetch.push(msg_slot(key, seq));
        }
        Ok(Value::Map(vec![
            (text("first"), num(t.first)),
            (text("more"), Value::Bool(more)),
        ]))
    }

    fn leave(&mut self, c: &Ctx<'_>) -> Done {
        let i = self.member(c.key()?, c.caller)?;
        let t = &mut self.topics[i];
        t.check_open()?;
        if !t.leaves.iter().any(|l| l == c.caller) {
            t.leaves.push(c.caller.to_string());
        }
        Ok(Value::Map(vec![]))
    }

    fn propose(&mut self, c: &Ctx<'_>) -> Done {
        let after = c.after()?;
        let i = self.member(c.key()?, c.caller)?;
        let t = &mut self.topics[i];
        t.check_open()?;
        if t.proposals.iter().filter(|x| x.by == c.caller).count() >= PROPOSALS_PER_MEMBER_MAX {
            return Err(refuse("conflict", "too many open proposals by this member"));
        }
        let id = t.next_proposal;
        t.next_proposal += 1;
        let prop = Proposal {
            id,
            by: c.caller.to_string(),
            epoch: t.epoch,
            after,
            recorded: vec![],
            commits: vec![],
            reveals: vec![],
            approvals: vec![],
            acked: false,
        };
        let hash = prop.hash(&t.key);
        t.proposals.push(prop);
        Ok(Value::Map(vec![
            (text("proposal"), num(id)),
            (text("proposal_hash"), Value::Bytes(hash.to_vec())),
        ]))
    }

    fn vote_record(&mut self, c: &Ctx<'_>) -> Done {
        let i = self.member(c.key()?, c.caller)?;
        let prop = self.topics[i].proposal(c.p)?;
        if !prop.recorded.iter().any(|w| w == c.caller) {
            prop.recorded.push(c.caller.to_string());
        }
        Ok(Value::Map(vec![]))
    }

    fn vote(&mut self, c: &Ctx<'_>) -> Done {
        let i = self.find(c.key()?)?;
        let t = &mut self.topics[i];
        let (members, epoch) = (t.members.clone(), t.epoch);
        let prop = t.proposal(c.p)?;
        let recorded = prop.recorded.iter().any(|w| w == c.caller);
        te::check_vote(&ids(&members), &id16(c.caller), prop.epoch, epoch, recorded).map_err(epoch_rules)?;
        match tv::mechanism(members.len()) {
            tv::Mechanism::AnonymousVeto => veto_post(c.key()?, prop, &members, c.caller, c.p)?,
            tv::Mechanism::Threshold => {
                if !prop.approvals.iter().any(|w| w == c.caller) {
                    prop.approvals.push(c.caller.to_string());
                }
            }
        }
        Ok(Value::Map(vec![]))
    }

    fn audit_ack(&mut self, c: &Ctx<'_>) -> Done {
        let i = self.find(c.key()?)?;
        let t = &mut self.topics[i];
        if t.auditor.as_deref() != Some(c.caller) {
            return Err(refuse("acl_denied", "only the topic's auditor acknowledges"));
        }
        t.proposal(c.p)?.acked = true;
        Ok(Value::Map(vec![]))
    }

    fn epoch(&mut self, c: &Ctx<'_>) -> Done {
        let n = c.p.uint("n").ok_or_else(|| bad("n"))?;
        let after = c.after()?;
        let cited = c.p.uint("proposal");
        let i = self.member(c.key()?, c.caller)?;
        let t = &self.topics[i];
        t.check_open()?;
        te::check_epoch_number(t.epoch, n).map_err(epoch_rules)?;
        if after.iter().any(|m| !t.members.contains(m) && !t.accepted.contains(m)) {
            return Err(refuse("not_accepted", "an added identity has not accepted"));
        }
        let proof = t.proof(cited, &after);
        let acked = t.auditor.is_none() || t.proposals.iter().any(|x| Some(x.id) == cited && x.acked);
        let out = te::check_epoch_change(&ids(&t.members), &ids(&after), &ids(&t.leaves), proof, acked)
            .map_err(epoch_rules)?;
        if t.persistent {
            // an identity may have joined other topics since it accepted
            for m in after.iter().filter(|m| !t.members.contains(m)) {
                tr::check_persistent_cap(self.persistent_count(m)).map_err(rules)?;
            }
        }
        let t = &mut self.topics[i];
        t.accepted.retain(|a| !after.contains(a));
        t.leaves.retain(|l| after.contains(l));
        t.members = after;
        t.epoch = n;
        t.proposals.clear();
        if out == te::Outcome::Closes {
            t.closed_at = Some(c.now);
        }
        Ok(Value::Map(vec![
            (text("epoch"), num(n)),
            (text("closed"), Value::Bool(t.closed_at.is_some())),
        ]))
    }

    fn expire(&mut self, c: &Ctx<'_>) -> Done {
        let i = self.member(c.key()?, c.caller)?;
        let t = &mut self.topics[i];
        if t.persistent {
            return Err(bad("a persistent topic does not expire"));
        }
        if t.expiry.is_some() || !tr::expiry_due(t.last_pub, c.now) {
            return Err(refuse("conflict", "expiry is not due, or already posted"));
        }
        t.expiry = Some(Expiry {
            posted: c.now,
            clock_ts: t.last_pub,
            newest: None,
        });
        Ok(Value::Map(vec![]))
    }

    fn dispute(&mut self, c: &Ctx<'_>) -> Done {
        let newest = c.p.uint("newest_ts").ok_or_else(|| bad("newest_ts"))?;
        let i = self.member(c.key()?, c.caller)?;
        let Some(e) = self.topics[i].expiry.as_mut() else {
            return Err(refuse("conflict", "no expiry is posted"));
        };
        if newest > c.now.saturating_add(tr::CLOCK_SKEW_SECS) {
            return Err(refuse("stale_ts", "newest_ts is ahead of the bus clock"));
        }
        e.newest = Some(e.newest.map_or(newest, |o| o.max(newest)));
        Ok(Value::Map(vec![]))
    }

    fn expire_run(&mut self, c: &Ctx<'_>, writes: &mut TopicWrites) -> Done {
        let i = self.member(c.key()?, c.caller)?;
        let t = &mut self.topics[i];
        let Some(e) = t.expiry.as_ref() else {
            return Err(refuse("conflict", "no expiry is posted"));
        };
        match tr::expiry_state(e.posted, c.now, e.clock_ts, e.newest) {
            tr::ExpiryState::Grace => Err(refuse("conflict", "the grace has not passed")),
            tr::ExpiryState::Disputed => {
                t.expiry = None;
                Err(rules(tr::Refuse::ExpiryDisputed))
            }
            tr::ExpiryState::Delete if !tr::expiry_due(t.last_pub, c.now) => {
                Err(refuse("conflict", "the topic was published to since"))
            }
            tr::ExpiryState::Delete => {
                self.delete(i, writes);
                Ok(Value::Map(vec![(text("deleted"), Value::Bool(true))]))
            }
        }
    }
}

// ---- the cubby (A-305): keyed by the caller ----

fn item_id(p: &Params) -> Result<[u8; 16], Refusal> {
    let id = p.bytes("id").ok_or_else(|| bad("id"))?;
    <[u8; 16]>::try_from(id).map_err(|_| bad("id is 16 bytes"))
}

/// One cubby action over the caller's index. `body` is the item row a `cubby_get` asked for.
#[allow(clippy::too_many_arguments)]
fn cubby_run(
    index: &mut Vec<cubby::Item>,
    caller: &str,
    action: &str,
    p: &Params,
    now: i64,
    body: Option<&[u8]>,
    writes: &mut TopicWrites,
    entry: &mut Option<cubby::LedgerEntry>,
) -> Done {
    // the caller's own, unless the request names another owner: that is refused
    let owner = id16(p.text("owner").unwrap_or(caller));
    let cubby_rules = |e: cubby::Refuse| (e.code(), String::new());
    cubby::check_owner(&owner, &id16(caller), true).map_err(cubby_rules)?;
    let mut record = |op, size| *entry = Some(cubby::ledger_entry(owner, op, size, now));
    match action {
        "cubby_put" => {
            let id = item_id(p)?;
            let body = p.bytes("body").ok_or_else(|| bad("body"))?;
            let size = cubby::stored_size(body.len() as u64);
            cubby::check_count(index, &id).map_err(cubby_rules)?;
            cubby::check_put(index, &id, size).map_err(cubby_rules)?;
            index.retain(|i| i.id != id);
            index.push(cubby::Item { id, size, ts: now });
            writes.push((item_slot(caller, &id), Some(body.to_vec())));
            record(cubby::Op::Put, size);
            Ok(Value::Map(vec![]))
        }
        "cubby_get" => {
            let id = item_id(p)?;
            let (Some(it), Some(b)) = (index.iter().find(|i| i.id == id), body) else {
                return Err(refuse("unknown_topic", "no such cubby item"));
            };
            record(cubby::Op::Get, it.size);
            Ok(Value::Map(vec![(text("body"), Value::Bytes(b.to_vec()))]))
        }
        "cubby_list" => {
            record(cubby::Op::List, cubby::used(index));
            let list = cubby::list_order(index)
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
        "cubby_delete" => {
            let id = item_id(p)?;
            let size = index.iter().find(|i| i.id == id).map(|i| i.size);
            if size.is_some() {
                index.retain(|i| i.id != id);
                writes.push((item_slot(caller, &id), None));
            }
            record(cubby::Op::Delete, size.unwrap_or(0));
            Ok(Value::Map(vec![]))
        }
        _ => Err(bad("unknown topic action")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worklog_flag_is_on_only_for_1() {
        for (value, on) in [
            (None, false),
            (Some(""), false),
            (Some("0"), false),
            (Some("true"), false),
            (Some("1"), true),
        ] {
            let asked = std::cell::RefCell::new(vec![]);
            let got = worklog_on(|name| {
                asked.borrow_mut().push(name.to_string());
                value.map(str::to_string)
            });
            assert_eq!(got, on, "{value:?}");
            assert_eq!(*asked.borrow(), ["PLASMA_CORE_WORKLOG_TOPIC"]);
        }
    }
}
