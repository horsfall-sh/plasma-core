// SPDX-License-Identifier: AGPL-3.0-only

//! The allowlist: a positive list of the store's own statements, checked on the parsed statement.
//!
//! Three layers, in the order they run. Each one alone would be an argument; together they are a
//! boundary.
//!
//! 1. **One statement, parsed.** The text must parse with `turso_parser` — the same parser family
//!    and version as the engine — to exactly one statement, and nothing may follow it. A string
//!    the parser cannot parse is refused rather than passed to the engine to interpret.
//! 2. **Shape.** The statement must be one of the kinds our bus sends, and the parsed form must
//!    not mention `attach`, `detach`, `load_extension`, `readfile` or `writefile` anywhere —
//!    including inside an expression, because the engine has `attach` and `load_extension` as
//!    *scalar functions* and not only as statements.
//! 3. **Identity.** The parsed statement must equal the parsed form of one of
//!    [`plasma_core_store::sql::templates::WIRE`] or of one statement of
//!    [`plasma_core_store::sql::SCHEMA`], and the argument count must match that template's
//!    parameters.
//!
//! Comparison is on the AST, never on the text, because the client between the bus and this server
//! reprints the SQL: `COUNT(*)` arrives as `COUNT (*)`, `x'00ff'` as `X'00ff'`, and every statement
//! gains a trailing `;` (`docs/design/store-server-l1.md` §3). AST equality is immune to all of it.
//!
//! A matched template also carries the **grants** it needs, derived from the parsed statement when
//! the allowlist is built (D47). The derivation runs at startup, never per request: a request's
//! statement is AST-equal to its template, so the template's grants are the request's grants by
//! construction. Deriving rather than keeping a parallel `WIRE_CAPS` table is the point — a
//! hand-ordered list of sixty entries beside a list of sixty statements is a silent-failure
//! machine, and `tests/sql_templates.rs` already exists because of one.

use turso_parser::ast::{As, Cmd, FromClause, InsertBody, OneSelect, ResultColumn, Select, SelectTable, Stmt, With};
use turso_parser::parser::Parser;

/// Why a statement was refused. The message reaches the bus as a statement error, so it says what
/// was refused and never what would have been accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn refuse(what: &str) -> Refused {
    Refused(format!("refused: {what}"))
}

/// One permission a statement needs. Four shapes, and no others — this is also the grammar the
/// `cap` claim uses on the wire.
///
/// There is deliberately no wildcard. `"*"` and `"<table>:*"` are refused when a token is
/// verified rather than expanded here, because a grant whose extent cannot be named is a grant
/// whose power cannot be bounded, and this server's habit is already to refuse what it cannot
/// understand (`deny_unknown_fields` on the token header).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grant {
    /// `<table>:read` — may appear as a read source (`SELECT … FROM <table>`).
    Read(String),
    /// `<table>:write` — may be the target of an `INSERT`, `UPDATE` or `DELETE`.
    Write(String),
    /// `tx` — `BEGIN IMMEDIATE`, `COMMIT`, `ROLLBACK`.
    Tx,
    /// `schema` — the `CREATE TABLE IF NOT EXISTS …` statements of `SCHEMA`.
    Schema,
    /// `flipback` — the A-167 driver token: `FENCE_ADVANCE` back to the previous slot, nothing
    /// else. Derived from no statement, so `bus_role` never holds it.
    Flipback,
}

impl std::fmt::Display for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Grant::Read(t) => write!(f, "{t}:read"),
            Grant::Write(t) => write!(f, "{t}:write"),
            Grant::Tx => f.write_str("tx"),
            Grant::Schema => f.write_str("schema"),
            Grant::Flipback => f.write_str("flipback"),
        }
    }
}

impl Grant {
    /// Parse one entry of a `cap` array. `None` means *refuse the token*, not "a grant that
    /// happens to match nothing".
    ///
    /// A table name is lowercase ascii, digits and underscores, as `SCHEMA` spells them — so
    /// `PAYLOAD:read` is refused rather than folded, and no case game can produce a grant that
    /// reads differently in a log line than it does in a check. The name is not required to be a
    /// table that exists: a grant for a table this schema does not have is understood perfectly
    /// well and matches no template, so it widens nothing, and tying verification to the schema
    /// would make a token's validity depend on which release is running.
    pub fn parse(s: &str) -> Option<Grant> {
        match s {
            "tx" => return Some(Grant::Tx),
            "schema" => return Some(Grant::Schema),
            "flipback" => return Some(Grant::Flipback),
            _ => {}
        }
        let (table, verb) = s.rsplit_once(':')?;
        if table.is_empty()
            || !table
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return None;
        }
        match verb {
            "read" => Some(Grant::Read(table.to_string())),
            "write" => Some(Grant::Write(table.to_string())),
            _ => None,
        }
    }
}

/// Identifiers that must not appear in a statement, at any depth.
const FORBIDDEN: [&str; 7] = [
    "attach",
    "detach",
    "load_extension",
    "readfile",
    "writefile",
    "fts5",
    "vacuum",
];

const OPEN_STAMPS: [&str; 2] = [
    "INSERT OR IGNORE INTO meta(key, value) VALUES ('nonce_epoch', ?1)",
    "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_v', 53)",
];

/// A-167 store fence: how a statement is treated when the caller's slot is not the active one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceClass {
    /// Reads, transaction control, `CREATE TABLE IF NOT EXISTS`, the open stamps.
    Free,
    /// Needs the active slot.
    Write,
    /// `CREATE INDEX IF NOT EXISTS`: free only if that index already exists (then a no-op).
    Index(String),
}

/// A-167 store fence: what a statement is inside a non-writer's deferred transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOnlyClass {
    /// A read, or `COMMIT`.
    Run,
    /// `CREATE TABLE IF NOT EXISTS`: a no-op if the table exists.
    Table(String),
    /// `CREATE INDEX IF NOT EXISTS`: a no-op if the index exists.
    Index(String),
    /// An open stamp: a no-op if the `meta` key exists.
    Stamp(&'static str),
    Refuse,
}

/// Transaction control, read from the parsed statement so comments cannot hide it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxWord {
    Begin,
    Commit,
    Rollback,
}

/// One allowed statement: its parsed form, how many `?n` parameters it binds, and the grants it
/// needs. The grants are derived from `stmt` at startup, so they cannot drift from it.
struct Template {
    /// The template as written in the shared table — kept so the grant table in the tests can be
    /// read against the SQL an author recognises, not against a reprinted AST.
    sql: &'static str,
    stmt: Stmt,
    params: usize,
    grants: Vec<Grant>,
}

/// The statements this server will run, parsed once at startup.
pub struct Allowlist {
    templates: Vec<Template>,
}

impl Allowlist {
    /// Build the allowlist from the shared table and the schema. Fails if a template does not
    /// parse or would itself be refused by the shape check — a contradiction worth catching at
    /// startup rather than on the first request.
    pub fn new() -> Result<Allowlist, Refused> {
        let mut templates = Vec::new();
        for sql in plasma_core_store::sql::templates::WIRE
            .iter()
            .copied()
            .chain(plasma_core_store::sql::SCHEMA.iter().copied())
            .chain([plasma_core_store::sql::FENCE_ADVANCE])
        {
            let stmt = parse_one(sql)?;
            shape_ok(&stmt).map_err(|e| Refused(format!("template {sql:?} would be refused: {e}")))?;
            let grants = grants_for(&stmt)
                .map_err(|e| Refused(format!("template {sql:?}: its grants cannot be derived: {e}")))?;
            templates.push(Template {
                sql,
                stmt,
                params: param_count(sql),
                grants,
            });
        }
        Ok(Allowlist { templates })
    }

    pub fn len(&self) -> usize {
        self.templates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    /// Check one statement and its argument count, and return the grants the caller must hold.
    ///
    /// The grants come from the matched template, not from a second parse of the request: the
    /// request's statement is AST-equal to the template's, so they are the same statement, and
    /// there is no second derivation to disagree with the first.
    pub fn check(&self, sql: &str, args: usize) -> Result<&[Grant], Refused> {
        if sql.len() > crate::limits::MAX_SQL_BYTES {
            return Err(refuse("statement longer than the limit"));
        }
        let stmt = parse_one(sql)?;
        shape_ok(&stmt)?;
        let matched = self.templates.iter().find(|t| t.stmt == stmt).ok_or_else(|| {
            refuse("statement is not one this store serves (plasma_core_store::sql::templates::WIRE)")
        })?;
        if matched.params != args {
            return Err(refuse("argument count does not match the statement's parameters"));
        }
        Ok(&matched.grants)
    }

    /// A-167: is this the fence advance statement?
    pub fn is_advance(&self, sql: &str) -> bool {
        parse_one(sql).is_ok_and(|s| parse_one(plasma_core_store::sql::FENCE_ADVANCE).is_ok_and(|a| a == s))
    }

    /// Which transaction control statement this is, if any.
    pub fn tx_word(&self, sql: &str) -> Option<TxWord> {
        match parse_one(sql).ok()? {
            Stmt::Begin { .. } => Some(TxWord::Begin),
            Stmt::Commit { .. } => Some(TxWord::Commit),
            Stmt::Rollback { .. } => Some(TxWord::Rollback),
            _ => None,
        }
    }

    /// A-167: how a non-writer's open transaction treats an accepted statement.
    pub fn read_only_class(&self, sql: &str) -> ReadOnlyClass {
        let Ok(stmt) = parse_one(sql) else {
            return ReadOnlyClass::Refuse;
        };
        for (stamp, key) in OPEN_STAMPS.iter().zip(["nonce_epoch", "schema_v"]) {
            if parse_one(stamp).is_ok_and(|t| t == stmt) {
                return ReadOnlyClass::Stamp(key);
            }
        }
        match &stmt {
            Stmt::Select(..) | Stmt::Commit { .. } => ReadOnlyClass::Run,
            Stmt::CreateTable { tbl_name, .. } => ReadOnlyClass::Table(tbl_name.name.as_str().to_string()),
            Stmt::CreateIndex { idx_name, .. } => ReadOnlyClass::Index(idx_name.name.as_str().to_string()),
            _ => ReadOnlyClass::Refuse,
        }
    }

    /// A-167: what the fence asks of a statement the allowlist has already accepted.
    pub fn fence_class(&self, sql: &str) -> FenceClass {
        let Ok(stmt) = parse_one(sql) else {
            return FenceClass::Write;
        };
        // the two stamps `SpinStores::open` sends; both are no-ops on a stamped store
        if OPEN_STAMPS.iter().any(|s| parse_one(s).is_ok_and(|t| t == stmt)) {
            return FenceClass::Free;
        }
        if let Stmt::CreateIndex { idx_name, .. } = &stmt {
            return FenceClass::Index(idx_name.name.as_str().to_string());
        }
        let writes = self
            .templates
            .iter()
            .find(|t| t.stmt == stmt)
            .is_none_or(|t| t.grants.iter().any(|g| matches!(g, Grant::Write(_))));
        if writes { FenceClass::Write } else { FenceClass::Free }
    }

    /// Every template's SQL beside the grants derived for it, for the test that asserts the table
    /// (§11 criterion 9) and for the startup line that prints how many statements are served.
    /// Every grant the wire templates need, together: the set an identity must hold to run the
    /// whole protocol, which is what a bus needs and nothing else does.
    ///
    /// It exists for `mint-token --caps bus`, which expands the role **at mint time** (D48). The
    /// server never consults it when checking a token: a role the server could re-expand behind
    /// an already-issued token is ambient authority with a friendlier spelling.
    pub fn bus_role(&self) -> Vec<Grant> {
        let mut all: Vec<Grant> = self.templates.iter().flat_map(|t| t.grants.iter().cloned()).collect();
        all.sort();
        all.dedup();
        all
    }

    pub fn derived(&self) -> Vec<(&'static str, Vec<Grant>)> {
        self.templates.iter().map(|t| (t.sql, t.grants.clone())).collect()
    }
}

/// The grants one statement needs, derived from its parsed form (D47).
///
/// The rules are §6's, one for one: a `SELECT` reads every table in its `FROM`; an `INSERT`,
/// `UPDATE` or `DELETE` writes its target; `BEGIN`/`COMMIT`/`ROLLBACK` need `tx`; `CREATE TABLE`
/// and `CREATE INDEX` need `schema`. A `RETURNING` clause adds no read grant — the row returned is
/// the row just written, which is the only template that uses one (`counters`).
///
/// Everything this function cannot account for is an `Err`, and `Allowlist::new` turns that into a
/// refusal to start. That is the whole safety argument: a statement whose tables cannot be
/// determined must never reach a request, where "no grants derived" would read as "no grants
/// needed". The check is in two halves — the walk below, and then `accounted`, which compares the
/// number of table names the walk consumed against the number the *rendered* AST contains. A
/// future template with a subquery in its `WHERE`, a CTE, or any table reference in a position
/// this code does not visit therefore fails at startup rather than passing unguarded.
fn grants_for(stmt: &Stmt) -> Result<Vec<Grant>, String> {
    let mut out = Vec::new();
    let mut seen = 0usize;
    match stmt {
        Stmt::Begin { .. } | Stmt::Commit { .. } | Stmt::Rollback { .. } => out.push(Grant::Tx),
        Stmt::CreateTable { tbl_name, .. } => {
            table(tbl_name)?;
            seen += 1;
            out.push(Grant::Schema);
        }
        Stmt::CreateIndex { idx_name, .. } => {
            // The index's own name is a `QualifiedName`; the table it indexes is a bare `Name`.
            table(idx_name)?;
            seen += 1;
            out.push(Grant::Schema);
        }
        Stmt::Select(select) => reads(select, &mut out, &mut seen)?,
        Stmt::Insert {
            with, tbl_name, body, ..
        } => {
            no_cte(with)?;
            out.push(Grant::Write(table(tbl_name)?));
            seen += 1;
            if let InsertBody::Select(select, _) = body {
                reads(select, &mut out, &mut seen)?;
            }
        }
        Stmt::Update(u) => {
            no_cte(&u.with)?;
            out.push(Grant::Write(table(&u.tbl_name)?));
            seen += 1;
            if let Some(from) = &u.from {
                from_tables(from, &mut out, &mut seen)?;
            }
        }
        Stmt::Delete { with, tbl_name, .. } => {
            no_cte(with)?;
            out.push(Grant::Write(table(tbl_name)?));
            seen += 1;
        }
        _ => return Err("a statement kind with no grant rule".to_string()),
    }
    accounted(stmt, seen)?;
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err("no grant at all, which would make it unguarded".to_string());
    }
    Ok(out)
}

/// Every table name in the rendered AST must be one the walk above visited.
///
/// `QualifiedName` is the parser's node for a *table-like* name, and `{:?}` on the statement
/// reaches every one of them at any depth — including inside an expression, which is exactly where
/// a subquery would hide. Counting is enough: if the walk consumed fewer than are there, something
/// referenced a table in a position this code does not read. The pseudo-table in `excluded.value`
/// is an `Expr::Qualified`, not a `QualifiedName`, so an upsert does not trip it.
fn accounted(stmt: &Stmt, seen: usize) -> Result<(), String> {
    let rendered = format!("{stmt:?}");
    let total = rendered.matches("QualifiedName").count();
    if total != seen {
        return Err(format!(
            "{total} table names in the parsed statement and only {seen} reached by the grant \
             derivation — a table is referenced somewhere this code does not look"
        ));
    }
    Ok(())
}

/// A CTE names a table that is not a table, so a `FROM` referring to it would derive a grant for
/// something the schema has never heard of. No template of ours has one; if one ever does, this
/// refuses to start and the rule gets written then.
fn no_cte(with: &Option<With>) -> Result<(), String> {
    if with.is_some() {
        return Err("a CTE, whose name is not a table".to_string());
    }
    Ok(())
}

/// One table name, as `SCHEMA` spells it. A schema-qualified name (`main.ledger`) is refused: this
/// server serves exactly one database and `ATTACH` is already forbidden, so a database prefix can
/// only be an attempt to name something else.
fn table(q: &turso_parser::ast::QualifiedName) -> Result<String, String> {
    if q.db_name.is_some() {
        return Err("a schema-qualified table name".to_string());
    }
    let name = q.name.as_str().to_ascii_lowercase();
    if name.is_empty() {
        return Err("an empty table name".to_string());
    }
    Ok(name)
}

fn reads(select: &Select, out: &mut Vec<Grant>, seen: &mut usize) -> Result<(), String> {
    no_cte(&select.with)?;
    one_select(&select.body.select, out, seen)?;
    for compound in &select.body.compounds {
        one_select(&compound.select, out, seen)?;
    }
    Ok(())
}

fn one_select(one: &OneSelect, out: &mut Vec<Grant>, seen: &mut usize) -> Result<(), String> {
    match one {
        OneSelect::Select { from: Some(from), .. } => from_tables(from, out, seen),
        // `SELECT 1`, and the `VALUES` half of every `INSERT`: no source, so nothing to read.
        OneSelect::Select { from: None, .. } | OneSelect::Values(_) => Ok(()),
    }
}

fn from_tables(from: &FromClause, out: &mut Vec<Grant>, seen: &mut usize) -> Result<(), String> {
    select_table(&from.select, out, seen)?;
    for join in &from.joins {
        select_table(&join.table, out, seen)?;
    }
    Ok(())
}

fn select_table(t: &SelectTable, out: &mut Vec<Grant>, seen: &mut usize) -> Result<(), String> {
    match t {
        SelectTable::Table(q, _, _) => {
            out.push(Grant::Read(table(q)?));
            *seen += 1;
            Ok(())
        }
        SelectTable::Select(select, _) => reads(select, out, seen),
        SelectTable::Sub(from, _) => from_tables(from, out, seen),
        SelectTable::TableCall(..) => Err("a table-valued function".to_string()),
    }
}

/// Drop the column labels the parser derives from the *source text*.
///
/// `SELECT COUNT(*) …` and `SELECT COUNT (*) …` parse to the same statement except for one field:
/// each unaliased result column carries an `ImplicitColumnName` holding the expression as it was
/// written, which is what SQLite names the column. The client's reprinting changes that text — the
/// capture shows `COUNT (*)` and `- 9223372036854775808` — so the label is exactly the part of the
/// AST that must not take part in the comparison. Dropping it cannot widen what we accept: the
/// label decides what a column is called in the answer, never what the statement does, and our
/// bus reads its columns by position.
///
/// Explicit `AS` aliases are left alone: those are ours, and a difference there is a real one.
fn blank_implicit_labels(stmt: &mut Stmt) {
    fn columns(cols: &mut [ResultColumn]) {
        for col in cols {
            if let ResultColumn::Expr(_, alias) = col
                && matches!(alias, Some(As::ImplicitColumnName(_)))
            {
                *alias = None;
            }
        }
    }
    fn select(select: &mut Select) {
        if let OneSelect::Select { columns: cols, .. } = &mut select.body.select {
            columns(cols);
        }
    }
    match stmt {
        Stmt::Select(s) => select(s),
        Stmt::Insert { body, returning, .. } => {
            columns(returning);
            if let InsertBody::Select(s, _) = body {
                select(s);
            }
        }
        Stmt::Update(u) => columns(&mut u.returning),
        Stmt::Delete { returning, .. } => columns(returning),
        _ => {}
    }
}

/// Lower-case everything outside quoted text, so that identifier case cannot decide a match.
///
/// SQLite identifiers are case-insensitive, and the client between us and the bus proves it: it
/// reprints `meta(key, value)` as `meta (KEY, value)`, because `key` is a keyword to its parser.
/// String literals, quoted identifiers and bracketed names keep their case exactly — a literal is
/// data, and `'checkpoint'` is not `'CHECKPOINT'`.
fn fold_case(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' | '`' => {
                // A quoted run, copied verbatim, including a doubled quote inside it.
                out.push(c);
                while let Some(q) = chars.next() {
                    out.push(q);
                    if q == c {
                        if chars.peek() == Some(&c) {
                            out.push(c);
                            chars.next();
                            continue;
                        }
                        break;
                    }
                }
            }
            '[' => {
                out.push(c);
                for q in chars.by_ref() {
                    out.push(q);
                    if q == ']' {
                        break;
                    }
                }
            }
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Parse to exactly one statement, with nothing following it.
fn parse_one(sql: &str) -> Result<Stmt, Refused> {
    let folded = fold_case(sql);
    let sql = folded.as_str();
    let mut parser = Parser::new(sql.as_bytes());
    let first = parser
        .next_cmd()
        .map_err(|e| refuse(&format!("unparsable SQL ({e})")))?;
    let stmt = match first {
        Some(Cmd::Stmt(stmt)) => stmt,
        Some(Cmd::Explain(_)) | Some(Cmd::ExplainQueryPlan { .. }) => {
            return Err(refuse("EXPLAIN"));
        }
        None => return Err(refuse("empty statement")),
    };
    match parser.next_cmd() {
        Ok(None) => {
            let mut stmt = stmt;
            blank_implicit_labels(&mut stmt);
            Ok(stmt)
        }
        Ok(Some(_)) => Err(refuse("more than one statement in a single request")),
        Err(e) => Err(refuse(&format!("trailing input is not a statement ({e})"))),
    }
}

/// The second layer: the statement kind, and no forbidden identifier anywhere in the parsed form.
fn shape_ok(stmt: &Stmt) -> Result<(), Refused> {
    match stmt {
        Stmt::Select(_)
        | Stmt::Insert { .. }
        | Stmt::Update(_)
        | Stmt::Delete { .. }
        | Stmt::Begin { .. }
        | Stmt::Commit { .. }
        | Stmt::Rollback { .. }
        | Stmt::CreateTable { .. }
        | Stmt::CreateIndex { .. } => {}
        _ => return Err(refuse("statement kind this store never issues")),
    }
    if let Stmt::Rollback {
        savepoint_name: Some(_),
        ..
    } = stmt
    {
        return Err(refuse("ROLLBACK TO a savepoint"));
    }
    // The parsed form, rendered: a cheap way to look everywhere at once, including function names
    // inside expressions and schema-qualified table names. It can only ever refuse too much, and
    // `Allowlist::new` proves no template of ours trips it.
    let rendered = format!("{stmt:?}").to_ascii_lowercase();
    for bad in FORBIDDEN {
        if rendered.contains(bad) {
            return Err(refuse(&format!("statement mentions {bad}")));
        }
    }
    Ok(())
}

/// How many `?n` parameters a statement binds: the highest index it names.
///
/// Our statements number their parameters (`?1`, `?2`, …) and never mix in bare `?`, so the
/// highest index is the count. A bare `?` or a named parameter makes this return `usize::MAX`, so
/// the argument-count check can never pass for a statement we did not write.
fn param_count(sql: &str) -> usize {
    let b = sql.as_bytes();
    let mut max = 0usize;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'?' {
            let mut j = i + 1;
            let mut n = 0usize;
            while j < b.len() && b[j].is_ascii_digit() {
                n = n * 10 + (b[j] - b'0') as usize;
                j += 1;
            }
            if j == i + 1 {
                return usize::MAX; // a bare `?`, which we never write
            }
            max = max.max(n);
            i = j;
        } else if b[i] == b':' || b[i] == b'@' || b[i] == b'$' {
            return usize::MAX; // a named parameter, which we never write
        } else {
            i += 1;
        }
    }
    max
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_is_folded_outside_quotes_only() {
        assert_eq!(
            fold_case("INSERT OR IGNORE INTO meta (KEY, value) VALUES ('nonce_epoch', ?1)"),
            "insert or ignore into meta (key, value) values ('nonce_epoch', ?1)"
        );
        assert_eq!(fold_case("SELECT 'Checkpoint'"), "select 'Checkpoint'");
        assert_eq!(fold_case("SELECT \"Quoted Name\""), "select \"Quoted Name\"");
        assert_eq!(fold_case("SELECT 'it''S'"), "select 'it''S'");
        assert_eq!(fold_case("SELECT X'00FF'"), "select x'00FF'");
    }

    #[test]
    fn parameters_are_counted_by_their_highest_index() {
        assert_eq!(param_count("SELECT 1 FROM frozen WHERE id = ?1"), 1);
        assert_eq!(
            param_count("INSERT INTO steps(txn, step, sender, msg_id) VALUES (?1, ?2, ?3, ?4)"),
            4
        );
        assert_eq!(param_count("COMMIT"), 0);
        assert_eq!(param_count("SELECT ?"), usize::MAX);
        assert_eq!(param_count("SELECT :name"), usize::MAX);
    }
}

#[cfg(test)]
mod fence_tests {
    use super::*;

    /// A schema bump changes the stamp's literal; this fails until `OPEN_STAMPS` follows.
    #[test]
    fn open_stamps_are_wire_templates() {
        for stamp in OPEN_STAMPS {
            assert!(plasma_core_store::sql::templates::WIRE.contains(&stamp), "{stamp}");
        }
    }

    /// A-167 condition (b): no served statement can write the fence row or its marker.
    #[test]
    fn no_template_writes_fence_state() {
        let wire = plasma_core_store::sql::templates::WIRE.iter();
        for sql in wire.chain(plasma_core_store::sql::SCHEMA.iter()) {
            let lower = sql.to_ascii_lowercase();
            if lower.starts_with("select") {
                continue;
            }
            assert!(!lower.contains("fence"), "{sql}");
            // a meta write names its key as a literal or a literal prefix, never a bare parameter
            if lower.contains("into meta") || lower.contains("from meta") || lower.contains("update meta") {
                let keys = [
                    "'quiesce_row_' ||",
                    "'quiesce_journal_' ||",
                    "'status_row_' ||",
                    "'status_row_%'",
                    "'topic_' ||",
                    "'audit_key_row_' ||",
                    "'checkpoint'",
                    "'nonce_epoch'",
                    "'schema_v'",
                ];
                assert!(keys.iter().any(|k| sql.contains(k)), "{sql}");
            }
        }
    }
}
