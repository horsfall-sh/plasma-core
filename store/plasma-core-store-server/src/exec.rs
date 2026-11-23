// SPDX-License-Identifier: AGPL-3.0-only

//! Running one allowlisted statement on one connection, and turning the engine's answer into the
//! protocol's.
//!
//! Rows are always drained, even when the client did not ask for them: a statement that is not
//! stepped to the end has not run, and `want_rows: false` is about what to *send back*, not about
//! what to execute.

use crate::protocol::{Col, Error, StmtResult, Value};

/// What one statement produced.
pub struct Executed {
    pub cols: Vec<Col>,
    pub rows: Vec<Vec<Value>>,
    pub affected: u64,
    pub last_rowid: Option<i64>,
}

impl Executed {
    pub fn into_stmt_result(self) -> StmtResult {
        StmtResult {
            cols: self.cols,
            rows: self.rows,
            affected_row_count: self.affected,
            last_insert_rowid: self.last_rowid.map(|i| i.to_string()),
            rows_read: 0,
            rows_written: 0,
            query_duration_ms: 0.0,
        }
    }
}

fn to_engine(v: &Value) -> turso::Value {
    match v {
        Value::Null => turso::Value::Null,
        Value::Integer(i) => turso::Value::Integer(*i),
        Value::Float(f) => turso::Value::Real(*f),
        Value::Text(s) => turso::Value::Text(s.clone()),
        Value::Blob(b) => turso::Value::Blob(b.clone()),
    }
}

fn from_engine(v: turso::Value) -> Value {
    match v {
        turso::Value::Null => Value::Null,
        turso::Value::Integer(i) => Value::Integer(i),
        turso::Value::Real(f) => Value::Float(f),
        turso::Value::Text(s) => Value::Text(s),
        turso::Value::Blob(b) => Value::Blob(b),
    }
}

/// The engine's error as a code the bus already knows how to read.
///
/// `SQLITE_BUSY` is the one that matters most: it is what a second writer gets while another
/// stream holds the write lock, and it is the answer the bus's `store_unavailable` path retries.
/// We never take a lock away from its holder to avoid it.
pub fn engine_error(e: &turso::Error) -> Error {
    let code = match e {
        turso::Error::Constraint(_) => "SQLITE_CONSTRAINT",
        turso::Error::Busy(_) | turso::Error::BusySnapshot(_) => "SQLITE_BUSY",
        turso::Error::Readonly(_) => "SQLITE_READONLY",
        turso::Error::DatabaseFull(_) => "SQLITE_FULL",
        turso::Error::Interrupt(_) => "SQLITE_INTERRUPT",
        turso::Error::NotAdb(_) => "SQLITE_NOTADB",
        turso::Error::Misuse(_) => "SQLITE_MISUSE",
        _ => "SQLITE_ERROR",
    };
    Error::new(code, e.to_string())
}

/// Run one statement. The allowlist has already accepted it.
pub fn run(conn: &turso::Connection, sql: &str, args: &[Value], want_rows: bool) -> Result<Executed, Error> {
    let params: Vec<turso::Value> = args.iter().map(to_engine).collect();
    let mut stmt = crate::drive(conn.prepare(sql)).map_err(|e| engine_error(&e))?;
    let mut rows = crate::drive(stmt.query(params)).map_err(|e| engine_error(&e))?;
    let cols: Vec<Col> = rows
        .columns()
        .iter()
        .map(|c| Col {
            name: Some(c.name().to_string()),
            decltype: c.decl_type().map(|t| t.to_string()),
        })
        .collect();
    let width = rows.column_count();
    let mut out = Vec::new();
    loop {
        match crate::drive(rows.next()) {
            Ok(Some(row)) => {
                if !want_rows {
                    continue;
                }
                if out.len() >= crate::limits::MAX_ROWS {
                    return Err(Error::new(
                        "PLASMA_CORE_TOO_MANY_ROWS",
                        "the result is larger than this store serves in one request",
                    ));
                }
                let mut cells = Vec::with_capacity(width);
                for i in 0..width {
                    match row.get_value(i) {
                        Ok(v) => cells.push(from_engine(v)),
                        Err(e) => return Err(engine_error(&e)),
                    }
                }
                out.push(cells);
            }
            Ok(None) => break,
            Err(e) => return Err(engine_error(&e)),
        }
    }
    let affected = stmt.n_change();
    let last_rowid = (affected > 0).then(|| conn.last_insert_rowid());
    Ok(Executed {
        cols,
        rows: out,
        affected,
        last_rowid,
    })
}
