// SPDX-License-Identifier: AGPL-3.0-only

//! Label routing (A-243 P3b, order 0635530539d2). Pure: no I/O, no clock, no send.
//!
//! `resolve` turns a role label ("peer-reviewer") into ONE named executor from `labels.yaml`
//! and a flow snapshot (`/api/flow`). It never changes the wire: the caller sends an ordinary
//! message `to=<chosen>`. A reserved label is refused. Missing data fails closed.

use serde_json::{Value, json};
use std::collections::BTreeMap;

/// One label's row of `labels.yaml`.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelDef {
    pub members: Vec<String>,
    pub exclude: Vec<String>,
    pub gate: bool,
    pub reserved: bool,
    pub backup: Option<String>,
}

/// The parsed file. Only the shape `labels.yaml` uses is accepted; anything else is an error.
#[derive(Debug, Clone, PartialEq)]
pub struct Labels {
    pub default_exclude: Vec<String>,
    pub labels: BTreeMap<String, LabelDef>,
}

fn split_top(s: &str) -> Vec<&str> {
    // split on commas that are not inside [] or ""
    let (mut out, mut depth, mut quote, mut start) = (vec![], 0i32, false, 0usize);
    for (i, c) in s.char_indices() {
        match c {
            '"' => quote = !quote,
            '[' if !quote => depth += 1,
            ']' if !quote => depth -= 1,
            ',' if !quote && depth == 0 => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = s[start..].trim();
    if !last.is_empty() {
        out.push(last);
    }
    out
}

fn unq(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

fn list(v: &str) -> Result<Vec<String>, String> {
    let v = v.trim();
    let inner = v
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| "not a list".to_string())?;
    Ok(split_top(inner)
        .into_iter()
        .map(unq)
        .filter(|x| !x.is_empty())
        .collect())
}

/// Exactly `true` or `false`; anything else (True, yes, 1, a typo) is a parse
/// error, so a typo can never turn a reserved label routable.
fn parse_bool(field: &str, v: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{field} must be true or false")),
    }
}

fn has_dup(v: &[String]) -> bool {
    v.iter().enumerate().any(|(i, a)| v[..i].contains(a))
}

fn exclude_ok(e: &str) -> bool {
    matches!(e, "author-of(parent)" | "builder-of(rc)" | "qa-of(rc)")
        || (!e.contains('(') && !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

impl Labels {
    /// Errors name a line number and a fixed reason only. They never echo file content: the
    /// error travels back in the RPC, so echoing would turn a wrong `labels_path` into an oracle.
    pub fn parse(text: &str) -> Result<Labels, String> {
        let mut lineno = 0usize;
        Labels::parse_inner(text, &mut lineno).map_err(|e| format!("line {lineno}: {e}"))
    }

    fn parse_inner(text: &str, lineno: &mut usize) -> Result<Labels, String> {
        let mut default_exclude = vec![];
        let mut labels = BTreeMap::new();
        let (mut in_labels, mut in_defaults, mut version) = (false, false, false);
        for raw in text.lines() {
            *lineno += 1;
            let line = raw.split('#').next().unwrap_or("");
            if line.trim().is_empty() {
                continue;
            }
            let indented = line.starts_with(' ');
            if !indented {
                in_labels = line.trim_end() == "labels:";
                in_defaults = line.trim_end() == "defaults:";
                if let Some(v) = line.strip_prefix("version:") {
                    if v.trim() != "1" {
                        return Err("unsupported version".into());
                    }
                    version = true;
                } else if !in_labels && !in_defaults {
                    return Err("unknown top-level key".into());
                }
                continue;
            }
            let (k, v) = line.trim().split_once(':').ok_or_else(|| "bad line".to_string())?;
            let (k, v) = (k.trim(), v.trim());
            if in_defaults {
                match k {
                    "exclude" => {
                        default_exclude = list(v)?;
                        if default_exclude.iter().any(|e| !exclude_ok(e)) {
                            return Err("bad exclude".into());
                        }
                    }
                    "backup_after" | "stall" => {}
                    _ => return Err("unknown defaults key".into()),
                }
            } else if in_labels {
                let body = v
                    .strip_prefix('{')
                    .and_then(|x| x.strip_suffix('}'))
                    .ok_or_else(|| "label is not a map".to_string())?;
                let (mut members, mut exclude, mut gate, mut reserved, mut backup) = (None, None, None, None, None);
                for kv in split_top(body) {
                    let (fk, fv) = kv.split_once(':').ok_or_else(|| "bad field".to_string())?;
                    let fv = fv.trim();
                    match fk.trim() {
                        "members" => members = Some(list(fv)?),
                        "exclude" => exclude = Some(list(fv)?),
                        "gate" => gate = Some(parse_bool("gate", fv)?),
                        "reserved" => reserved = Some(parse_bool("reserved", fv)?),
                        "backup" => backup = Some(if fv == "null" { None } else { Some(unq(fv)) }),
                        _ => return Err("unknown field".into()),
                    }
                }
                let def = LabelDef {
                    members: members.ok_or_else(|| "no members".to_string())?,
                    exclude: exclude.unwrap_or_default(),
                    gate: gate.ok_or_else(|| "no gate".to_string())?,
                    reserved: reserved.ok_or_else(|| "no reserved".to_string())?,
                    backup: backup.unwrap_or(None),
                };
                if !name_ok(k)
                    || def.members.iter().any(|m| !name_ok(m))
                    || def.backup.as_deref().is_some_and(|b| !name_ok(b))
                {
                    return Err("bad name".into());
                }
                if !def.reserved && def.members.is_empty() {
                    return Err("empty members on a non-reserved label".into());
                }
                if let Some(b) = &def.backup
                    && !def.members.contains(b)
                {
                    return Err("backup is not a member".into());
                }
                if def.exclude.iter().any(|e| !exclude_ok(e)) {
                    return Err("bad exclude".into());
                }
                if has_dup(&def.members) {
                    return Err("duplicate member".into());
                }
                if labels.insert(k.to_string(), def).is_some() {
                    return Err("duplicate label".into());
                }
            } else {
                return Err("stray line".into());
            }
        }
        if !version {
            return Err("no version".into());
        }
        if labels.is_empty() {
            return Err("no labels".into());
        }
        Ok(Labels {
            default_exclude,
            labels,
        })
    }
}

/// One agent's row from the flow snapshot.
#[derive(Debug, Clone, Default)]
pub struct Load {
    pub open_claims: u64,
    pub queued: u64,
    pub idle_s: Option<i64>,
    pub p50_s: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    LoggedOut,
    AtQuota,
}

#[derive(Debug, Clone, Default)]
pub struct Inputs {
    pub parent_author: Option<String>,
    pub builder_of_rc: Option<String>,
    pub qa_of_rc: Option<String>,
    pub areas: Vec<String>,
    pub load: BTreeMap<String, Load>,
    /// agent -> areas of its open tasks
    pub holds: BTreeMap<String, Vec<String>>,
    /// agent -> presence; an agent missing here is UNKNOWN
    pub presence: BTreeMap<String, Presence>,
    pub target_s: Option<i64>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    // an empty or blank role input is absent, so the fail-closed check sees it
    v.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
}

/// `p50_s` must be present: an integer, or null meaning "no data". Missing or any other type errors.
fn p50_field(row: &Value, name: &str) -> Result<Option<i64>, String> {
    match row.get("p50_s") {
        Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("agents.{name}.p50_s: not an integer or null")),
        None => Err(format!("agents.{name}.p50_s: missing")),
    }
}

fn num_u(row: &Value, name: &str, k: &str) -> Result<u64, String> {
    row.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("agents.{name}.{k}: missing or not a non-negative integer"))
}

impl Inputs {
    /// From the `bus_route` argument object. Unknown presence words are an error, not a guess.
    pub fn from_json(v: &Value) -> Result<Inputs, String> {
        let mut i = Inputs {
            parent_author: s(v, "parent_author"),
            builder_of_rc: s(v, "builder_of_rc"),
            qa_of_rc: s(v, "qa_of_rc"),
            ..Default::default()
        };
        // fail closed: a present value of the wrong type is an error, never a silent drop
        if let Some(x) = v.get("target_s") {
            let n = x.as_i64().ok_or("target_s: an integer is required")?;
            if n < 0 {
                return Err("target_s: negative".to_string());
            }
            i.target_s = Some(n);
        }
        if let Some(x) = v.get("areas") {
            i.areas = str_list(x, "areas")?;
        }
        for k in ["parent_author", "builder_of_rc", "qa_of_rc"] {
            if let Some(x) = v.get(k)
                && !x.is_string()
            {
                return Err(format!("{k}: a string is required"));
            }
        }
        if let Some(a) = v.get("agents") {
            let m = a.as_object().ok_or("agents: an object is required")?;
            for (name, row) in m {
                let idle_s = match row.get("idle_s") {
                    None | Some(Value::Null) => None,
                    Some(x) => match x.as_i64() {
                        Some(n) if n >= 0 => Some(n),
                        _ => return Err(format!("agents.{name}.idle_s: not a non-negative integer or null")),
                    },
                };
                let p50_s = p50_field(row, name)?;
                if p50_s.is_some_and(|n| n < 0) {
                    return Err(format!("agents.{name}.p50_s: negative"));
                }
                i.load.insert(
                    name.clone(),
                    Load {
                        open_claims: num_u(row, name, "open_claims")?,
                        queued: num_u(row, name, "queued")?,
                        idle_s,
                        p50_s,
                    },
                );
                if let Some(x) = row.get("areas") {
                    i.holds
                        .insert(name.clone(), str_list(x, &format!("agents.{name}.areas"))?);
                }
            }
        }
        if let Some(pv) = v.get("presence") {
            // A-201: a presence that is not an object is refused, not skipped.
            let Some(m) = pv.as_object() else {
                return Err("presence: not an object".to_string());
            };
            for (name, p) in m {
                let p = match p.as_str() {
                    Some("present") => Presence::Present,
                    Some("absent") => Presence::Absent,
                    Some("logged_out") => Presence::LoggedOut,
                    Some("at_quota") => Presence::AtQuota,
                    other => return Err(format!("presence.{name}: unknown value {other:?}")),
                };
                i.presence.insert(name.clone(), p);
            }
        }
        // a presence for an agent with no row applies to nobody: refuse it
        if let Some(n) = i.presence.keys().find(|n| !i.load.contains_key(*n)) {
            return Err(format!("presence.{n}: not an agent in the flow"));
        }
        Ok(i)
    }
}

/// An array of strings, or an error naming `what`.
fn str_list(x: &Value, what: &str) -> Result<Vec<String>, String> {
    x.as_array()
        .filter(|a| a.iter().all(Value::is_string))
        .map(|a| a.iter().filter_map(|y| y.as_str().map(str::to_string)).collect())
        .ok_or_else(|| format!("{what}: an array of strings is required"))
}

/// A flow snapshot older than this is refused: routing on stale load is a guess.
pub const FLOW_MAX_AGE_S: i64 = 300;

/// `as_of_ts` may lead `now` by at most this much (clock skew); more is refused.
const FLOW_MAX_SKEW_S: i64 = 60;

/// Keys the caller may add to the API snapshot; anything else is refused.
const EXTRA_KEYS: &[&str] = &[
    "presence",
    "target_s",
    "areas",
    "parent_author",
    "builder_of_rc",
    "qa_of_rc",
    "holds",
];

impl Inputs {
    /// Pure adapter from a real `/api/flow` body (`agents` is an ARRAY of
    /// `{agent, open_txns, queue_depth, idle_s, claim_to_done{label:{p50_s}}}`) to `Inputs`.
    /// The caller passes the data and `now` (unix s); nothing here does I/O.
    /// `extra` carries what the API does not: presence, target_s, areas, role inputs, holds.
    /// Fail closed: stale or future snapshot, duplicate or blank agent names, a
    /// non-integer count, a negative or non-integer `idle_s`/`p50_s`, a wrong-typed or
    /// unknown `extra` value, or a presence/hold naming an agent with no flow row are all errors.
    pub fn from_api_flow(api: &Value, label: &str, now: i64, extra: &Value) -> Result<Inputs, String> {
        let as_of = api
            .get("as_of_ts")
            .and_then(Value::as_i64)
            .ok_or("flow: as_of_ts missing or not an integer")?;
        let age = now.saturating_sub(as_of);
        if age > FLOW_MAX_AGE_S {
            return Err(format!("flow: stale ({age}s old, max {FLOW_MAX_AGE_S}s)"));
        }
        if age < -FLOW_MAX_SKEW_S {
            return Err("flow: as_of_ts is in the future".to_string());
        }
        let extra = extra.as_object().ok_or("extra: an object is required")?;
        if let Some(k) = extra.keys().find(|k| !EXTRA_KEYS.contains(&k.as_str())) {
            return Err(format!("extra.{k}: not allowed"));
        }
        // from_json drops wrong-typed values silently, so the types are checked here
        if let Some(v) = extra.get("target_s") {
            v.as_i64().ok_or("extra.target_s: an integer is required")?;
        }
        if let Some(v) = extra.get("areas") {
            v.as_array()
                .filter(|a| a.iter().all(Value::is_string))
                .ok_or("extra.areas: an array of strings is required")?;
        }
        for k in ["parent_author", "builder_of_rc", "qa_of_rc"] {
            if let Some(v) = extra.get(k) {
                v.as_str().ok_or_else(|| format!("extra.{k}: a string is required"))?;
            }
        }
        let rows = api
            .get("agents")
            .and_then(Value::as_array)
            .ok_or("flow: agents must be an array")?;
        let mut agents = serde_json::Map::new();
        for row in rows {
            let name = row
                .get("agent")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .ok_or("flow: an agent row has no name")?;
            if agents.contains_key(name) {
                return Err(format!("flow: duplicate agent {name}"));
            }
            let count = |k: &str| {
                row.get(k)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("flow: agents.{name}.{k}: missing or not a non-negative integer"))
            };
            let by_label = row
                .get("claim_to_done")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("flow: agents.{name}.claim_to_done: missing or not an object"))?;
            // no series for this label = no data; a series must say p50_s (null or integer)
            let p50 = match by_label.get(label) {
                None => Value::Null,
                Some(series) => match p50_field(series, name)? {
                    Some(n) if n < 0 => return Err(format!("flow: agents.{name}.p50_s: negative")),
                    other => other.map_or(Value::Null, Value::from),
                },
            };
            // idle_s: absent or null is unknown; otherwise a non-negative integer
            let idle = match row.get("idle_s") {
                None | Some(Value::Null) => Value::Null,
                Some(v) => match v.as_i64() {
                    Some(n) if n >= 0 => Value::from(n),
                    _ => {
                        return Err(format!(
                            "flow: agents.{name}.idle_s: not a non-negative integer or null"
                        ));
                    }
                },
            };
            agents.insert(
                name.to_string(),
                json!({
                    "open_claims": count("open_txns")?,
                    "queued": count("queue_depth")?,
                    "idle_s": idle,
                    "p50_s": p50,
                }),
            );
        }
        let mut merged = serde_json::Map::new();
        for (k, v) in extra {
            if k != "holds" {
                merged.insert(k.clone(), v.clone());
            }
        }
        merged.insert("agents".to_string(), Value::Object(agents));
        let mut i = Inputs::from_json(&Value::Object(merged))?;
        // a presence or hold for an agent with no flow row applies to nobody: refuse it
        for name in i.presence.keys() {
            if !i.load.contains_key(name) {
                return Err(format!("extra.presence.{name}: not an agent in the flow"));
            }
        }
        if let Some(h) = extra.get("holds") {
            let h = h.as_object().ok_or("extra.holds: an object is required")?;
            for (name, areas) in h {
                if !i.load.contains_key(name) {
                    return Err(format!("extra.holds.{name}: not an agent in the flow"));
                }
                let areas = areas
                    .as_array()
                    .and_then(|a| {
                        a.iter()
                            .map(|x| x.as_str().map(str::to_string))
                            .collect::<Option<Vec<_>>>()
                    })
                    .ok_or_else(|| format!("extra.holds.{name}: an array of strings is required"))?;
                i.holds.insert(name.clone(), areas);
            }
        }
        Ok(i)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Chosen(String),
    /// The affinity holder is out for now: wait for them, never a second agent on the same files.
    Wait(String),
    /// No eligible agent: the task stays offered (the 1 h / 4 h timers live in the reconciler).
    Offered,
    Refuse(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub agent: String,
    pub score: Option<f64>,
    pub excluded_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub label: String,
    pub gate: bool,
    pub backup: Option<String>,
    pub outcome: Outcome,
    pub table: Vec<Row>,
    pub reason: String,
}

impl Decision {
    fn refuse(label: &str, why: &str, gate: bool, backup: Option<String>, table: Vec<Row>) -> Decision {
        Decision {
            label: label.into(),
            gate,
            backup,
            outcome: Outcome::Refuse(why.into()),
            table,
            reason: why.into(),
        }
    }

    pub fn chosen(&self) -> Option<&str> {
        match &self.outcome {
            Outcome::Chosen(a) => Some(a),
            _ => None,
        }
    }

    /// Logged BEFORE any send: `routed: label=.. chosen=.. table=.. reason=..`.
    pub fn log_line(&self) -> String {
        let chosen = match &self.outcome {
            Outcome::Chosen(a) => a.clone(),
            Outcome::Wait(a) => format!("wait:{a}"),
            Outcome::Offered => "offered".into(),
            Outcome::Refuse(_) => "refused".into(),
        };
        let table: Vec<String> = self
            .table
            .iter()
            .map(|r| match (&r.excluded_by, r.score) {
                (Some(x), _) => format!("{}=excluded:{x}", r.agent),
                (None, Some(sc)) => format!("{}={sc:.2}", r.agent),
                (None, None) => format!("{}=-", r.agent),
            })
            .collect();
        format!(
            "routed: label={} chosen={} table=[{}] reason={}",
            clean(&self.label),
            clean(&chosen),
            clean(&table.join(",")),
            clean(&self.reason)
        )
    }

    pub fn to_json(&self) -> Value {
        let (kind, who) = match &self.outcome {
            Outcome::Chosen(a) => ("chosen", Some(a.clone())),
            Outcome::Wait(a) => ("wait", Some(a.clone())),
            Outcome::Offered => ("offered", None),
            Outcome::Refuse(_) => ("refused", None),
        };
        json!({
            "label": self.label, "outcome": kind, "agent": who, "gate": self.gate, "backup": self.backup,
            "reason": self.reason, "log": self.log_line(),
            "table": self.table.iter().map(|r| json!({"agent": r.agent, "score": r.score, "excluded_by": r.excluded_by})).collect::<Vec<_>>(),
        })
    }
}

fn role_exclusion(e: &str, agent: &str, i: &Inputs) -> bool {
    match e {
        "author-of(parent)" => i.parent_author.as_deref() == Some(agent),
        "builder-of(rc)" => i.builder_of_rc.as_deref() == Some(agent),
        "qa-of(rc)" => i.qa_of_rc.as_deref() == Some(agent),
        name => name == agent,
    }
}

/// Resolve `label` to one executor. See the module doc.
pub fn resolve(labels: &Labels, label: &str, i: &Inputs) -> Decision {
    let Some(def) = labels.labels.get(label) else {
        return Decision::refuse(label, "unknown_label", false, None, vec![]);
    };
    let (gate, backup) = (def.gate, def.backup.clone());
    if def.reserved {
        return Decision::refuse(label, "reserved", gate, backup, vec![]);
    }
    // Fail closed: a role token whose input is absent would exclude nobody, so
    // the author could be picked as their own reviewer. Refuse instead.
    for e in def.exclude.iter().chain(labels.default_exclude.iter()) {
        let missing = match e.as_str() {
            "author-of(parent)" => i.parent_author.is_none(),
            "builder-of(rc)" => i.builder_of_rc.is_none(),
            "qa-of(rc)" => i.qa_of_rc.is_none(),
            x if x.contains('(') => {
                return Decision::refuse(label, &format!("unknown_role_token:{x}"), gate, backup, vec![]);
            }
            _ => false,
        };
        if missing {
            return Decision::refuse(label, &format!("no_role_input:{e}"), gate, backup, vec![]);
        }
    }
    let mut table = vec![];
    let mut elig: Vec<String> = vec![];
    let mut note_unknown = false;
    for m in &def.members {
        let by_role = def
            .exclude
            .iter()
            .chain(labels.default_exclude.iter())
            .find(|e| role_exclusion(e, m, i));
        if let Some(e) = by_role {
            table.push(Row {
                agent: m.clone(),
                score: None,
                excluded_by: Some(e.clone()),
            });
            continue;
        }
        let why = match i.presence.get(m) {
            Some(Presence::Present) => None,
            Some(Presence::Absent) => Some("not-present"),
            Some(Presence::LoggedOut) => Some("logged-out"),
            Some(Presence::AtQuota) => Some("at-quota"),
            None if gate => Some("presence-unknown"),
            None => {
                note_unknown = true;
                None
            }
        };
        if let Some(w) = why {
            table.push(Row {
                agent: m.clone(),
                score: None,
                excluded_by: Some(w.into()),
            });
            continue;
        }
        table.push(Row {
            agent: m.clone(),
            score: None,
            excluded_by: None,
        });
        elig.push(m.clone());
    }
    // Affinity: a member who holds an open task on the same files. Role exclusions do not
    // pin the task (an author holding the area must not block his own review); a transient
    // exclusion does: wait for him, never a second agent on the same files.
    if !i.areas.is_empty() {
        let mut pinned: Option<(Outcome, String)> = None;
        for row in &table {
            let holds = i
                .holds
                .get(&row.agent)
                .is_some_and(|h| h.iter().any(|a| i.areas.contains(a)));
            if !holds {
                continue;
            }
            match &row.excluded_by {
                None => {
                    // The pin is a choice like any other: it takes the same fail-closed checks
                    // as the scored path (a target, and a flow row for the holder), so a pin
                    // cannot route on inputs the score would have refused (excluded-agent-2 F8).
                    pinned = Some(if i.target_s.filter(|t| *t > 0).is_none() {
                        (Outcome::Refuse("no_target".into()), "no_target".into())
                    } else if !i.load.contains_key(&row.agent) {
                        let why = format!("no_flow_row:{}", row.agent);
                        (Outcome::Refuse(why.clone()), why)
                    } else {
                        (Outcome::Chosen(row.agent.clone()), "affinity".into())
                    });
                }
                Some(x)
                    if matches!(
                        x.as_str(),
                        "not-present" | "logged-out" | "at-quota" | "presence-unknown"
                    ) =>
                {
                    pinned = Some((Outcome::Wait(row.agent.clone()), format!("affinity holder {x}")));
                }
                Some(_) => continue,
            }
            break;
        }
        if let Some((outcome, reason)) = pinned {
            return Decision {
                label: label.into(),
                gate,
                backup,
                outcome,
                table,
                reason,
            };
        }
    }
    if elig.is_empty() {
        return Decision {
            label: label.into(),
            gate,
            backup,
            outcome: Outcome::Offered,
            table,
            reason: "no eligible agent".into(),
        };
    }
    let Some(target) = i.target_s.filter(|t| *t > 0) else {
        return Decision::refuse(label, "no_target", gate, backup, table);
    };
    // "no data" for p50_s scores neutral, never idle: the median of the rows that have
    // data, or mid-scale (half the target) if none do
    let mut known: Vec<i64> = i.load.values().filter_map(|l| l.p50_s).map(|p| p.max(0)).collect();
    known.sort_unstable();
    let neutral = match known.len() {
        0 => target as f64 / 2.0,
        n if n % 2 == 1 => known[n / 2] as f64,
        n => (known[n / 2 - 1] as f64 + known[n / 2] as f64) / 2.0,
    };
    let mut scored: Vec<(String, f64, i64)> = vec![];
    for a in &elig {
        let Some(l) = i.load.get(a) else {
            return Decision::refuse(label, &format!("no_flow_row:{a}"), gate, backup, table);
        };
        let sc = l.open_claims as f64 + l.queued as f64 + l.p50_s.map_or(neutral, |p| p.max(0) as f64) / target as f64;
        scored.push((a.clone(), sc, l.idle_s.unwrap_or(0)));
    }
    for (a, sc, _) in &scored {
        if let Some(r) = table.iter_mut().find(|r| &r.agent == a) {
            r.score = Some(*sc);
        }
    }
    // lowest score wins; a tie goes to the longest idle; then name, so the answer is stable
    scored.sort_by(|x, y| x.1.total_cmp(&y.1).then(y.2.cmp(&x.2)).then(x.0.cmp(&y.0)));
    let tie = scored.len() > 1 && scored[0].1.total_cmp(&scored[1].1).is_eq();
    let mut reason = if tie {
        "lowest score; tie to longest idle".to_string()
    } else {
        "lowest score".to_string()
    };
    if note_unknown {
        reason.push_str("; presence unknown");
    }
    Decision {
        label: label.into(),
        gate,
        backup,
        outcome: Outcome::Chosen(scored[0].0.clone()),
        table,
        reason,
    }
}

/// "next: label:<name>" on a DONE line: exactly one label token, nothing else on that item.
/// A log field with every control or non-ASCII character made `_`: one line, no delimiters.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '_' })
        .collect()
}

/// A label key, member or backup name: 1 to 64 bytes of `[A-Za-z0-9_.-]`.
fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn parse_next_label(line: &str) -> Result<String, &'static str> {
    // the handoff line writes `Next:`; a DONE line may write `next:`
    let at = line.to_ascii_lowercase().find("next:").ok_or("no next:")?;
    let rest = &line[at + "next:".len()..];
    let rest = rest.split('|').next().unwrap_or("");
    let toks: Vec<&str> = rest.split_whitespace().filter(|t| t.starts_with("label:")).collect();
    match toks.as_slice() {
        [] => Err("no label"),
        [t] => {
            let n = &t["label:".len()..];
            let n = n.trim_end_matches([',', ';', '.', '|']);
            if n.is_empty() {
                Err("empty label")
            } else if n.len() > 64 {
                Err("label too long")
            } else if n
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                Ok(n.to_string())
            } else {
                Err("odd characters")
            }
        }
        _ => Err("more than one label"),
    }
}

/// Largest `labels.yaml` the resolver will read.
pub const LABELS_MAX_BYTES: u64 = 64 * 1024;

/// Read a labels file for `bus_route`. Fails closed: the resolved path must be a regular
/// file under the configured labels dir, named exactly `labels.yaml`, at most `LABELS_MAX_BYTES`, valid UTF-8. Errors are
/// fixed words and never carry file content.
pub fn read_labels_file(dir: Option<&str>, path: &str) -> Result<String, &'static str> {
    use std::io::Read;
    // the one fixed labels dir comes from config; unset or unresolvable refuses
    let dir = dir.filter(|d| !d.is_empty()).ok_or("labels dir not configured")?;
    let dir = std::fs::canonicalize(dir).map_err(|_| "labels dir unresolvable")?;
    let p = std::fs::canonicalize(path).map_err(|_| "labels path refused")?;
    if !p.starts_with(&dir) {
        return Err("labels path refused");
    }
    if p.file_name().and_then(|n| n.to_str()) != Some("labels.yaml") {
        return Err("not named labels.yaml");
    }
    let f = std::fs::File::open(&p).map_err(|_| "cannot open")?;
    if !f.metadata().map_err(|_| "cannot stat")?.is_file() {
        return Err("not a regular file");
    }
    let mut buf = Vec::new();
    f.take(LABELS_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "cannot read")?;
    if buf.len() as u64 > LABELS_MAX_BYTES {
        return Err("too large");
    }
    String::from_utf8(buf).map_err(|_| "not utf-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    const Y: &str = "version: 1\ndefaults:\n  exclude: [excluded-agent-1]\n  backup_after: 8h\nlabels:\n  builder: {members: [a, b, c], exclude: [\"author-of(parent)\"], gate: false, reserved: false, backup: a}\n  gated: {members: [a, b], exclude: [\"author-of(parent)\", \"qa-of(rc)\"], gate: true, reserved: false, backup: null}\n  apply: {members: [s], exclude: [], gate: true, reserved: true, backup: null}\n  solo: {members: [excluded-agent-1], exclude: [], gate: false, reserved: false, backup: null}\n";

    fn lab() -> Labels {
        Labels::parse(Y).unwrap()
    }

    fn inp(rows: &[(&str, u64, u64, i64, i64)]) -> Inputs {
        let mut i = Inputs {
            target_s: Some(3600),
            // neutral role inputs: nobody in the fixture holds these roles
            parent_author: Some("nobody".into()),
            builder_of_rc: Some("nobody".into()),
            qa_of_rc: Some("nobody".into()),
            ..Default::default()
        };
        for (n, o, q, idle, p50) in rows {
            i.load.insert(
                n.to_string(),
                Load {
                    open_claims: *o,
                    queued: *q,
                    idle_s: Some(*idle),
                    p50_s: Some(*p50),
                },
            );
            i.presence.insert(n.to_string(), Presence::Present);
        }
        i
    }

    #[test]
    fn r1_reserved_is_refused() {
        let d = resolve(&lab(), "apply", &inp(&[("s", 0, 0, 0, 0)]));
        assert_eq!(d.outcome, Outcome::Refuse("reserved".into()));
    }

    #[test]
    fn r2_r3_author_and_qa_are_excluded() {
        let mut i = inp(&[("a", 0, 0, 0, 0), ("b", 5, 5, 0, 0)]);
        i.parent_author = Some("a".into());
        assert_eq!(resolve(&lab(), "gated", &i).chosen(), Some("b"));
        i.qa_of_rc = Some("b".into());
        assert_eq!(resolve(&lab(), "gated", &i).outcome, Outcome::Offered);
    }

    #[test]
    fn r20_missing_role_input_fails_closed() {
        let mut i = inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]);
        i.parent_author = None;
        assert_eq!(
            resolve(&lab(), "gated", &i).outcome,
            Outcome::Refuse("no_role_input:author-of(parent)".into())
        );
        assert_eq!(
            resolve(&lab(), "builder", &i).outcome,
            Outcome::Refuse("no_role_input:author-of(parent)".into())
        );
        i.parent_author = Some("nobody".into());
        i.qa_of_rc = None;
        assert_eq!(
            resolve(&lab(), "gated", &i).outcome,
            Outcome::Refuse("no_role_input:qa-of(rc)".into())
        );
        // a label with no role token still resolves with every role input None
        let mut j = inp(&[("excluded-agent-1", 0, 0, 0, 0)]);
        j.parent_author = None;
        j.builder_of_rc = None;
        j.qa_of_rc = None;
        assert_eq!(resolve(&lab(), "solo", &j).outcome, Outcome::Offered);
    }

    #[test]
    fn r4_stock_trader_never_chosen() {
        let mut i = inp(&[("excluded-agent-1", 0, 0, 0, 0)]);
        i.presence.insert("excluded-agent-1".into(), Presence::Present);
        assert_eq!(resolve(&lab(), "solo", &i).outcome, Outcome::Offered);
    }

    #[test]
    fn r5_r6_affinity() {
        let mut i = inp(&[("a", 9, 9, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]);
        i.areas = vec!["x.rs".into()];
        i.holds.insert("a".into(), vec!["x.rs".into()]);
        let d = resolve(&lab(), "builder", &i);
        assert_eq!((d.chosen(), d.reason.as_str()), (Some("a"), "affinity"));
        i.presence.insert("a".into(), Presence::AtQuota);
        assert_eq!(resolve(&lab(), "builder", &i).outcome, Outcome::Wait("a".into()));
        // a holder excluded by ROLE (the author) does not pin the task
        i.presence.insert("a".into(), Presence::Present);
        i.parent_author = Some("a".into());
        assert_eq!(resolve(&lab(), "builder", &i).chosen(), Some("b"));
    }

    #[test]
    fn an_affinity_pin_takes_the_same_fail_closed_checks_as_the_score() {
        // excluded-agent-2 F8: the pin returned Chosen before the target and flow-row checks
        let mut i = inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]);
        i.areas = vec!["x.rs".into()];
        i.holds.insert("a".into(), vec!["x.rs".into()]);
        i.target_s = None;
        assert_eq!(
            resolve(&lab(), "builder", &i).outcome,
            Outcome::Refuse("no_target".into())
        );
        i.target_s = Some(0);
        assert_eq!(
            resolve(&lab(), "builder", &i).outcome,
            Outcome::Refuse("no_target".into())
        );
        i.target_s = Some(3600);
        i.load.remove("a");
        assert_eq!(
            resolve(&lab(), "builder", &i).outcome,
            Outcome::Refuse("no_flow_row:a".into())
        );
    }

    #[test]
    fn r7_r8_lowest_score_then_longest_idle() {
        let i = inp(&[("a", 2, 0, 10, 0), ("b", 1, 0, 10, 0), ("c", 1, 0, 99, 0)]);
        let d = resolve(&lab(), "builder", &i);
        assert_eq!(d.chosen(), Some("c"));
        assert!(d.reason.contains("tie"));
    }

    #[test]
    fn r9_target_zero_or_missing_refuses_without_panic() {
        let mut i = inp(&[("a", 0, 0, 0, 7200), ("b", 9, 0, 0, 0), ("c", 9, 0, 0, 0)]);
        i.target_s = Some(0);
        assert_eq!(
            resolve(&lab(), "builder", &i).outcome,
            Outcome::Refuse("no_target".into())
        );
        i.target_s = None;
        assert_eq!(
            resolve(&lab(), "builder", &i).outcome,
            Outcome::Refuse("no_target".into())
        );
        i.target_s = Some(3600);
        let sc = resolve(&lab(), "builder", &i)
            .table
            .iter()
            .find(|r| r.agent == "a")
            .and_then(|r| r.score);
        assert_eq!(sc, Some(2.0));
    }

    #[test]
    fn r10_r12_none_eligible_is_offered() {
        let mut i = inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]);
        i.presence.insert("a".into(), Presence::LoggedOut);
        i.presence.insert("b".into(), Presence::AtQuota);
        i.presence.insert("c".into(), Presence::Absent);
        assert_eq!(resolve(&lab(), "builder", &i).outcome, Outcome::Offered);
    }

    #[test]
    fn r11_presence_unknown_refuses_on_gate_and_notes_otherwise() {
        let mut i = inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]);
        i.presence.clear();
        assert_eq!(
            resolve(&lab(), "gated", &i).outcome,
            Outcome::Offered,
            "gate label: unknown presence is not eligible"
        );
        let d = resolve(&lab(), "builder", &i);
        assert!(d.chosen().is_some() && d.reason.contains("presence unknown"));
    }

    #[test]
    fn a201_a_presence_that_is_not_an_object_is_refused() {
        let row = json!({"open_claims": 0, "queued": 0, "idle_s": 5, "p50_s": 1});
        let bad = json!({"agents": {"a": row}, "areas": ["x"], "target_s": 10, "presence": "present"});
        assert!(
            Inputs::from_json(&bad).is_err(),
            "a string presence is refused, not skipped"
        );
    }

    #[test]
    fn r13_missing_flow_row_fails_closed() {
        let mut i = inp(&[("a", 0, 0, 0, 0)]);
        i.presence.insert("b".into(), Presence::Present);
        i.load.remove("b");
        i.presence.insert("c".into(), Presence::Absent);
        let d = resolve(&lab(), "builder", &i);
        assert_eq!(d.outcome, Outcome::Refuse("no_flow_row:b".into()));
    }

    #[test]
    fn p3e1_from_json_is_strict_like_from_api_flow() {
        let row = json!({"open_claims": 0, "queued": 0, "idle_s": 5, "p50_s": 1});
        let ok = json!({"agents": {"a": row.clone()}, "areas": ["x"], "target_s": 10});
        assert!(Inputs::from_json(&ok).is_ok());
        for bad in [
            json!({"agents": {"a": row.clone()}, "areas": "x"}),
            json!({"agents": {"a": row.clone()}, "areas": [1]}),
            json!({"agents": {"a": row.clone()}, "target_s": "10"}),
            json!({"agents": {"a": row.clone()}, "target_s": -1}),
            json!({"agents": {"a": row.clone()}, "parent_author": 7}),
            json!({"agents": {"a": {"open_claims": 0, "queued": 0, "idle_s": -3, "p50_s": 1}}}),
            json!({"agents": {"a": {"open_claims": 0, "queued": 0, "idle_s": 5, "p50_s": -1}}}),
            json!({"agents": {"a": {"open_claims": 0, "queued": 0, "idle_s": "x", "p50_s": 1}}}),
            json!({"agents": {"a": {"open_claims": 0, "queued": 0, "idle_s": 5, "p50_s": 1, "areas": "x"}}}),
            json!({"agents": [1]}),
            json!({"agents": {"a": row.clone()}, "presence": {"ghost": "present"}}),
        ] {
            assert!(Inputs::from_json(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn p3e2_done_line_label_is_capped_at_64() {
        let ok = format!("DONE | Next: label:{}", "a".repeat(64));
        assert!(parse_next_label(&ok).is_ok());
        let long = format!("DONE | Next: label:{}", "a".repeat(65));
        assert_eq!(parse_next_label(&long), Err("label too long"));
    }

    #[test]
    fn p3e3_names_are_checked_and_log_line_is_one_clean_line() {
        let y = |k: &str, m: &str, b: &str| {
            format!(
                "version: 1\nlabels:\n  {k}: {{members: [{m}], exclude: [], gate: false, reserved: false, backup: {b}}}\n"
            )
        };
        assert!(Labels::parse(&y("ok", "a", "null")).is_ok());
        assert!(Labels::parse(&y("ok", "a\u{1b}b", "null")).is_err());
        assert!(Labels::parse(&y("ok", "a;b", "null")).is_err());
        assert!(Labels::parse(&y("o=k", "a", "null")).is_err());
        assert!(Labels::parse(&y("ok", &"a".repeat(65), "null")).is_err());
        let mut d = resolve(&lab(), "builder", &inp(&[("a", 0, 0, 5, 0)]));
        d.reason = "x\ny\u{1b}[0m".into();
        let l = d.log_line();
        assert!(!l.contains('\n') && !l.contains('\u{1b}'), "{l:?}");
    }

    #[test]
    fn r14_log_line_has_every_field() {
        let d = resolve(
            &lab(),
            "builder",
            &inp(&[("a", 1, 0, 5, 0), ("b", 0, 0, 5, 0), ("c", 3, 0, 5, 0)]),
        );
        let l = d.log_line();
        for f in [
            "routed: label=builder",
            "chosen=b",
            "table=[",
            "a=1.00",
            "reason=lowest score",
        ] {
            assert!(l.contains(f), "{l}");
        }
    }

    #[test]
    fn r16_next_label_is_strict() {
        assert_eq!(
            parse_next_label("DONE x | next: label:peer-reviewer | taking: y").as_deref(),
            Ok("peer-reviewer")
        );
        for bad in [
            "next: label:a label:b",
            "next: label:",
            "next: label:Bad_Name",
            "next: kingsguard",
            "label:a",
        ] {
            assert!(parse_next_label(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn r18_labels_parse_errors() {
        let bad = |t: &str| Labels::parse(t).is_err();
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [a], gate: false, reserved: false, color: red}\n"
        ));
        let one = "  x: {members: [a], exclude: [], gate: false, reserved: false, backup: null}\n";
        assert!(bad(&format!("version: 1\nlabels:\n{one}{one}")), "duplicate");
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [], exclude: [], gate: false, reserved: false, backup: null}\n"
        ));
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [a], exclude: [], gate: false, reserved: false, backup: z}\n"
        ));
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [a], exclude: [\"wat(parent)\"], gate: false, reserved: false, backup: null}\n"
        ));
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [a], exclude: [], gate: false, reserved: True, backup: null}\n"
        ));
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [a], exclude: [], gate: yes, reserved: false, backup: null}\n"
        ));
        assert!(bad(
            "version: 1\nlabels:\n  x: {members: [a], exclude: [], gate: false, reserved: ture, backup: null}\n"
        ));
        assert!(bad("version: 2\nlabels:\n"));
    }

    #[test]
    fn r19_gate_and_backup_are_carried() {
        let d = resolve(
            &lab(),
            "builder",
            &inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]),
        );
        assert_eq!((d.gate, d.backup.as_deref()), (false, Some("a")));
    }

    #[test]
    fn the_shipped_shape_parses() {
        let t = "version: 1\ndefaults:\n  exclude: [excluded-agent-1]\n  stall: {offered_m1: 1h, to_hand: 4h}\nlabels:\n  money: {members: [], exclude: [], gate: true, reserved: true, backup: null}   # never routed\n";
        assert!(Labels::parse(t).is_ok());
    }

    // ---- A-243 P3b fix batch (order 6b54aa0cec1f) ----

    #[test]
    fn f1_parse_errors_never_echo_file_content() {
        let secret = "SECRETVALUE123";
        for t in [
            format!("{secret}\n"),
            format!("version: {secret}\nlabels:\n"),
            format!("version: 1\n{secret}: x\n"),
            format!(
                "version: 1\nlabels:\n  x: {{members: [a], exclude: [], gate: {secret}, reserved: false, backup: null}}\n"
            ),
            format!(
                "version: 1\nlabels:\n  x: {{members: [a], exclude: [], gate: false, reserved: false, backup: null, {secret}: 1}}\n"
            ),
        ] {
            let e = Labels::parse(&t).unwrap_err();
            assert!(!e.contains(secret), "echoed: {e}");
        }
    }

    #[test]
    fn f2_empty_role_input_is_absent_and_refuses() {
        let v = serde_json::json!({"parent_author": "", "builder_of_rc": "  ", "qa_of_rc": "q"});
        let mut i = Inputs::from_json(&v).unwrap();
        assert_eq!(i.parent_author, None);
        assert_eq!(i.builder_of_rc, None);
        i.load.insert(
            "a".into(),
            Load {
                open_claims: 0,
                queued: 0,
                idle_s: Some(0),
                p50_s: Some(0),
            },
        );
        i.presence.insert("a".into(), Presence::Present);
        let d = resolve(&lab(), "builder", &i);
        assert!(matches!(d.outcome, Outcome::Refuse(_)), "{d:?}");
    }

    #[test]
    fn f3_default_exclude_is_validated_and_unknown_token_refuses() {
        let bad = "version: 1\ndefaults:\n  exclude: [\"wat(parent)\"]\nlabels:\n  x: {members: [a], exclude: [], gate: false, reserved: false, backup: null}\n";
        assert!(Labels::parse(bad).is_err());
        let mut l = lab();
        l.labels.get_mut("builder").unwrap().exclude = vec!["wat(parent)".into()];
        let d = resolve(
            &l,
            "builder",
            &inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]),
        );
        assert!(matches!(d.outcome, Outcome::Refuse(_)), "{d:?}");
    }

    #[test]
    fn f4_broken_agent_rows_are_errors_not_idle() {
        for row in [
            serde_json::json!({"queued": 0, "p50_s": 1}),
            serde_json::json!({"open_claims": null, "queued": 0, "p50_s": 1}),
            serde_json::json!({"open_claims": "0", "queued": 0, "p50_s": 1}),
            serde_json::json!({"open_claims": 0, "p50_s": 1}),
            serde_json::json!({"open_claims": 0, "queued": 0}),
            serde_json::json!({"open_claims": 0, "queued": 0, "p50_s": 1.5}),
            serde_json::json!({"open_claims": 0, "queued": 0, "p50_s": true}),
            serde_json::json!({"open_claims": 0, "queued": 0, "p50_s": "x"}),
            serde_json::json!({"open_claims": -1, "queued": 0, "p50_s": 1}),
        ] {
            let v = serde_json::json!({"agents": {"a": row}});
            assert!(Inputs::from_json(&v).is_err(), "{v}");
        }
        let ok = serde_json::json!({"agents": {"a": {"open_claims": 0, "queued": 0, "p50_s": 1}}});
        assert!(Inputs::from_json(&ok).is_ok());
    }

    #[test]
    fn f5_next_label_stops_at_pipe() {
        assert!(parse_next_label("DONE x | next: kingsguard | taking: label:peer-reviewer").is_err());
        assert_eq!(
            parse_next_label("DONE x | next: label:a | taking: label:b").as_deref(),
            Ok("a")
        );
    }

    #[test]
    fn f6_duplicate_members_rejected() {
        let t =
            "version: 1\nlabels:\n  x: {members: [a, a], exclude: [], gate: false, reserved: false, backup: null}\n";
        assert!(Labels::parse(t).is_err());
    }

    #[test]
    fn f1_labels_file_is_confined_and_capped() {
        let d = std::env::temp_dir().join(format!("p3b-f1-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let dir = Some(d.to_str().unwrap());
        let ok = d.join("labels.yaml");
        std::fs::write(&ok, Y).unwrap();
        assert_eq!(read_labels_file(dir, ok.to_str().unwrap()).as_deref(), Ok(Y));
        // wrong basename: a secret-looking file is never opened
        let other = d.join("secret.txt");
        std::fs::write(&other, "SECRETVALUE123\n").unwrap();
        assert_eq!(
            read_labels_file(dir, other.to_str().unwrap()),
            Err("not named labels.yaml")
        );
        // a symlink named labels.yaml that points elsewhere resolves to the target name
        let sub = d.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let link = sub.join("labels.yaml");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert_eq!(
            read_labels_file(dir, link.to_str().unwrap()),
            Err("not named labels.yaml")
        );
        // a directory named labels.yaml is not a regular file
        let dd = d.join("dir").join("labels.yaml");
        std::fs::create_dir_all(&dd).unwrap();
        assert!(read_labels_file(dir, dd.to_str().unwrap()).is_err());
        // oversize
        let big = d.join("big").join("labels.yaml");
        std::fs::create_dir_all(big.parent().unwrap()).unwrap();
        std::fs::write(&big, vec![b'a'; (LABELS_MAX_BYTES + 1) as usize]).unwrap();
        assert_eq!(read_labels_file(dir, big.to_str().unwrap()), Err("too large"));
        assert!(read_labels_file(dir, d.join("missing").join("labels.yaml").to_str().unwrap()).is_err());
        // a path that does not exist and one outside the dir get the same fixed word,
        // so a caller cannot learn whether a path exists
        assert_eq!(
            read_labels_file(dir, d.join("missing").join("labels.yaml").to_str().unwrap()),
            Err("labels path refused")
        );
        // pin: unset dir refuses; a labels.yaml outside the dir refuses; a symlink
        // inside the dir that points at a labels.yaml outside refuses
        assert_eq!(
            read_labels_file(None, ok.to_str().unwrap()),
            Err("labels dir not configured")
        );
        assert_eq!(
            read_labels_file(Some(""), ok.to_str().unwrap()),
            Err("labels dir not configured")
        );
        let out = std::env::temp_dir().join(format!("p3b-f1-out-{}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("labels.yaml"), Y).unwrap();
        assert_eq!(
            read_labels_file(dir, out.join("labels.yaml").to_str().unwrap()),
            Err("labels path refused")
        );
        let esc = d.join("esc");
        std::fs::create_dir_all(&esc).unwrap();
        std::os::unix::fs::symlink(out.join("labels.yaml"), esc.join("labels.yaml")).unwrap();
        assert_eq!(
            read_labels_file(dir, esc.join("labels.yaml").to_str().unwrap()),
            Err("labels path refused")
        );
        // a dir-symlink escaping the pinned dir
        std::os::unix::fs::symlink(&out, d.join("lnk")).unwrap();
        assert_eq!(
            read_labels_file(dir, d.join("lnk").join("labels.yaml").to_str().unwrap()),
            Err("labels path refused")
        );
        // a dot-dot path out of the dir
        let dd2 = format!(
            "{}/sub/../../{}/labels.yaml",
            d.to_str().unwrap(),
            out.file_name().unwrap().to_str().unwrap()
        );
        assert!(read_labels_file(dir, &dd2).is_err());
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn f4_null_p50_is_no_data_scored_neutral() {
        let v = serde_json::json!({"agents": {"a": {"open_claims": 0, "queued": 0, "p50_s": null}}});
        assert_eq!(Inputs::from_json(&v).unwrap().load["a"].p50_s, None);
        // a (no data) vs b (p50 = target, the only known row): a takes the median = b's value, so a ties b
        // and is NOT picked as most idle by virtue of the gap; c with a clearly lower p50 wins
        let mut i = inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 3600), ("c", 0, 0, 0, 0)]);
        i.load.get_mut("a").unwrap().p50_s = None;
        let d = resolve(&lab(), "builder", &i);
        assert_eq!(d.chosen(), Some("c"), "{d:?}");
        let sa = d.table.iter().find(|r| r.agent == "a").unwrap().score.unwrap();
        let sb = d.table.iter().find(|r| r.agent == "b").unwrap().score.unwrap();
        let sc = d.table.iter().find(|r| r.agent == "c").unwrap().score.unwrap();
        assert!(sa > sc && sa <= sb, "{sa} {sb} {sc}");
        // none known: mid-scale (half the target), not zero
        let mut j = inp(&[("a", 0, 0, 0, 0), ("b", 0, 0, 0, 0), ("c", 0, 0, 0, 0)]);
        for l in j.load.values_mut() {
            l.p50_s = None;
        }
        let d = resolve(&lab(), "builder", &j);
        assert!(
            d.table.iter().filter_map(|r| r.score).all(|s| (s - 0.5).abs() < 1e-9),
            "{d:?}"
        );
    }

    // ---- A-243 adapter: Inputs::from_api_flow ----

    fn api(agents: Value) -> Value {
        json!({"as_of_ts": 1000, "agents": agents})
    }

    fn arow(n: &str, open: u64, q: u64, series: Value) -> Value {
        json!({"agent": n, "open_txns": open, "queue_depth": q, "last_activity": 990,
               "idle_s": 10, "idle_with_work": false, "claim_to_done": series})
    }

    fn ex() -> Value {
        json!({"target_s": 3600, "parent_author": "nobody", "builder_of_rc": "nobody", "qa_of_rc": "nobody"})
    }

    #[test]
    fn adapter_maps_real_flow_rows() {
        let a = api(json!([
            arow("a", 2, 1, json!({"builder": {"p50_s": 600}})),
            arow("b", 0, 0, json!({"other": {"p50_s": 5}})),
        ]));
        let i = Inputs::from_api_flow(&a, "builder", 1100, &ex()).unwrap();
        assert_eq!(i.load["a"].open_claims, 2);
        assert_eq!(i.load["a"].queued, 1);
        assert_eq!(i.load["a"].p50_s, Some(600));
        assert_eq!(i.load["a"].idle_s, Some(10));
        // no series for this label is "no data", not an error
        assert_eq!(i.load["b"].p50_s, None);
        assert_eq!(i.target_s, Some(3600));
    }

    #[test]
    fn adapter_refuses_stale_future_and_missing_clock() {
        let a = api(json!([arow("a", 0, 0, json!({}))]));
        assert!(Inputs::from_api_flow(&a, "x", 1300, &ex()).is_ok()); // exactly 300 s
        assert!(
            Inputs::from_api_flow(&a, "x", 1301, &ex())
                .unwrap_err()
                .contains("stale")
        );
        assert!(
            Inputs::from_api_flow(&a, "x", 900, &ex())
                .unwrap_err()
                .contains("future")
        );
        assert!(Inputs::from_api_flow(&a, "x", 940, &ex()).is_ok()); // 60 s skew ok
        let no_ts = json!({"as_of_ts": null, "agents": []});
        assert!(Inputs::from_api_flow(&no_ts, "x", 1000, &ex()).is_err());
        assert!(Inputs::from_api_flow(&json!({"agents": []}), "x", 1000, &ex()).is_err());
    }

    #[test]
    fn adapter_refuses_duplicates_blank_names_and_bad_shapes() {
        let ok = || arow("a", 0, 0, json!({}));
        let dup = api(json!([ok(), ok()]));
        assert!(
            Inputs::from_api_flow(&dup, "x", 1000, &ex())
                .unwrap_err()
                .contains("duplicate")
        );
        let dup_ws = api(json!([ok(), arow(" a ", 0, 0, json!({}))]));
        assert!(Inputs::from_api_flow(&dup_ws, "x", 1000, &ex()).is_err());
        let blank = api(json!([arow("  ", 0, 0, json!({}))]));
        assert!(Inputs::from_api_flow(&blank, "x", 1000, &ex()).is_err());
        // agents as an object (the from_json shape) is not the API shape
        let obj = json!({"as_of_ts": 1000, "agents": {"a": {}}});
        assert!(Inputs::from_api_flow(&obj, "x", 1000, &ex()).is_err());
        // counts: missing, negative, float, string all error
        for bad in [json!(null), json!(-1), json!(1.5), json!("2")] {
            let mut r = ok();
            r["open_txns"] = bad.clone();
            assert!(
                Inputs::from_api_flow(&api(json!([r])), "x", 1000, &ex()).is_err(),
                "{bad}"
            );
            let mut r = ok();
            r["queue_depth"] = bad;
            assert!(Inputs::from_api_flow(&api(json!([r])), "x", 1000, &ex()).is_err());
        }
        let mut r = ok();
        r.as_object_mut().unwrap().remove("claim_to_done");
        assert!(Inputs::from_api_flow(&api(json!([r])), "x", 1000, &ex()).is_err());
    }

    #[test]
    fn adapter_series_must_state_p50_and_extra_is_closed() {
        let missing = api(json!([arow("a", 0, 0, json!({"x": {"n": 3}}))]));
        assert!(Inputs::from_api_flow(&missing, "x", 1000, &ex()).is_err());
        let null = api(json!([arow("a", 0, 0, json!({"x": {"p50_s": null}}))]));
        assert_eq!(
            Inputs::from_api_flow(&null, "x", 1000, &ex()).unwrap().load["a"].p50_s,
            None
        );
        let float = api(json!([arow("a", 0, 0, json!({"x": {"p50_s": 1.5}}))]));
        assert!(Inputs::from_api_flow(&float, "x", 1000, &ex()).is_err());
        let a = api(json!([arow("a", 0, 0, json!({}))]));
        // the caller cannot smuggle agents (or anything unknown) through extra
        for bad in [json!({"agents": {}}), json!({"surprise": 1}), json!([]), json!(null)] {
            assert!(Inputs::from_api_flow(&a, "x", 1000, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn adapter_extra_carries_presence_and_holds_and_resolves() {
        let a = api(json!([arow("a", 0, 0, json!({})), arow("b", 5, 5, json!({})),]));
        let mut e = ex();
        e["presence"] = json!({"a": "present", "b": "present"});
        e["holds"] = json!({"b": ["core"]});
        e["areas"] = json!(["core"]);
        let i = Inputs::from_api_flow(&a, "builder", 1000, &e).unwrap();
        assert_eq!(i.holds["b"], vec!["core".to_string()]);
        assert_eq!(i.presence["a"], Presence::Present);
        // and the resolver accepts what the adapter built
        let d = resolve(&lab(), "builder", &i);
        assert_eq!(d.outcome, Outcome::Chosen("b".into()));
        assert_eq!(d.reason, "affinity");
        let mut bad = ex();
        bad["holds"] = json!({"b": [1]});
        assert!(Inputs::from_api_flow(&a, "x", 1000, &bad).is_err());
        let mut bad = ex();
        bad["presence"] = json!({"a": "asleep"});
        assert!(Inputs::from_api_flow(&a, "x", 1000, &bad).is_err());
    }

    #[test]
    fn adapter_checks_idle_p50_extra_types_and_unknown_names() {
        let one = |r: Value| api(json!([r]));
        let ok = || arow("a", 0, 0, json!({"x": {"p50_s": 5}}));
        // idle_s: null and absent are unknown; a string, float or negative is refused
        let mut r = ok();
        r["idle_s"] = json!(null);
        assert_eq!(
            Inputs::from_api_flow(&one(r), "x", 1000, &ex()).unwrap().load["a"].idle_s,
            None
        );
        let mut r = ok();
        r.as_object_mut().unwrap().remove("idle_s");
        assert!(Inputs::from_api_flow(&one(r), "x", 1000, &ex()).is_ok());
        for bad in [json!("5"), json!(1.5), json!(-1), json!(true)] {
            let mut r = ok();
            r["idle_s"] = bad.clone();
            assert!(
                Inputs::from_api_flow(&one(r), "x", 1000, &ex()).is_err(),
                "idle_s {bad}"
            );
        }
        // negative p50_s refused
        let neg = one(arow("a", 0, 0, json!({"x": {"p50_s": -3}})));
        assert!(
            Inputs::from_api_flow(&neg, "x", 1000, &ex())
                .unwrap_err()
                .contains("negative")
        );
        // wrong-typed extra values are errors, one per key
        let a = one(ok());
        let cases = [
            ("target_s", json!("3600")),
            ("target_s", json!(1.5)),
            ("areas", json!([1])),
            ("areas", json!("core")),
            ("parent_author", json!(7)),
            ("builder_of_rc", json!(null)),
            ("qa_of_rc", json!(["x"])),
        ];
        for (k, v) in cases {
            let mut e = ex();
            e[k] = v.clone();
            assert!(Inputs::from_api_flow(&a, "x", 1000, &e).is_err(), "{k}={v}");
        }
        // presence or holds naming an agent with no flow row are refused
        let mut e = ex();
        e["presence"] = json!({"typo": "present"});
        assert!(
            Inputs::from_api_flow(&a, "x", 1000, &e)
                .unwrap_err()
                .contains("not an agent")
        );
        let mut e = ex();
        e["holds"] = json!({"typo": ["core"]});
        assert!(
            Inputs::from_api_flow(&a, "x", 1000, &e)
                .unwrap_err()
                .contains("not an agent")
        );
    }
}
