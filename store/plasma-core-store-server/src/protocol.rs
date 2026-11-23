// SPDX-License-Identifier: AGPL-3.0-only

//! The hrana v3 subset, as types that refuse anything else.
//!
//! Only the requests a Spin-hosted bus actually sends are modelled; the shapes are those recorded
//! in a capture of the pinned client's traffic (pre-release probe, not shipped) and specified
//! by Turso's `serverless/PROTOCOL.md` v3. Every struct is `deny_unknown_fields`, so a field we
//! have never seen is a refusal rather than something silently ignored — on a security
//! boundary, an ignored field is an unreviewed feature.
//!
//! What is deliberately *not* here: `execute`, `sequence`, `describe`, `store_sql`, `close_sql`,
//! stored-SQL ids, named arguments, replication indexes, and every condition form but `ok`. Each
//! is a branch of a client we do not control, none is used by our bus, and a branch we do not
//! parse is a branch we cannot get wrong.

use serde::{Deserialize, Serialize};

// ---- requests ------------------------------------------------------------------------------

/// `POST /v3/pipeline` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineReq {
    #[serde(default)]
    pub baton: Option<String>,
    pub requests: Vec<StreamReq>,
}

/// `POST /v3/cursor` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorReq {
    #[serde(default)]
    pub baton: Option<String>,
    pub batch: Batch,
}

/// The three request types the client sends on a pipeline. An unknown `type` fails to parse.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamReq {
    Batch { batch: Batch },
    GetAutocommit {},
    Close {},
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub steps: Vec<BatchStep>,
    /// Present and null in every recorded request; a value would mean replication, which we do
    /// not serve.
    #[serde(default)]
    pub replication_index: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchStep {
    #[serde(default)]
    pub condition: Option<Cond>,
    pub stmt: Stmt,
}

/// The only condition `Batch::from_iter` produces: "step *n* succeeded".
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Cond {
    Ok { step: u32 },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stmt {
    /// Required here, though optional in the protocol: the alternative is `sql_id`, and we do not
    /// serve stored SQL.
    pub sql: String,
    #[serde(default)]
    pub sql_id: Option<i32>,
    #[serde(default)]
    pub args: Vec<Value>,
    #[serde(default)]
    pub named_args: Vec<serde_json::Value>,
    #[serde(default)]
    pub want_rows: Option<bool>,
    #[serde(default)]
    pub replication_index: Option<u64>,
}

// ---- values --------------------------------------------------------------------------------

/// A SQLite value on the wire. Integers travel as decimal strings and blobs as base64 (the client
/// emits it unpadded and trims padding on the way in, so we accept both and emit unpadded).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Value, D::Error> {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            Null,
            Integer { value: String },
            Float { value: f64 },
            Text { value: String },
            Blob { base64: String },
        }
        Ok(match Wire::deserialize(de)? {
            Wire::Null => Value::Null,
            Wire::Integer { value } => Value::Integer(
                value
                    .parse()
                    .map_err(|_| D::Error::custom("integer must be a decimal string"))?,
            ),
            Wire::Float { value } => Value::Float(value),
            Wire::Text { value } => Value::Text(value),
            Wire::Blob { base64 } => {
                Value::Blob(crate::b64_decode(&base64).ok_or_else(|| D::Error::custom("blob must be base64"))?)
            }
        })
    }
}

impl Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut m = ser.serialize_map(None)?;
        match self {
            Value::Null => m.serialize_entry("type", "null")?,
            Value::Integer(i) => {
                m.serialize_entry("type", "integer")?;
                m.serialize_entry("value", &i.to_string())?;
            }
            Value::Float(f) => {
                m.serialize_entry("type", "float")?;
                m.serialize_entry("value", f)?;
            }
            Value::Text(s) => {
                m.serialize_entry("type", "text")?;
                m.serialize_entry("value", s)?;
            }
            Value::Blob(b) => {
                m.serialize_entry("type", "blob")?;
                m.serialize_entry("base64", &crate::b64_encode(b))?;
            }
        }
        m.end()
    }
}

// ---- responses -----------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct PipelineResp {
    pub baton: Option<String>,
    pub base_url: Option<String>,
    pub results: Vec<StreamResult>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamResult {
    Ok { response: StreamResp },
    Error { error: Error },
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamResp {
    Batch { result: BatchResult },
    GetAutocommit { is_autocommit: bool },
    Close {},
}

#[derive(Debug, Serialize)]
pub struct BatchResult {
    pub step_results: Vec<Option<StmtResult>>,
    pub step_errors: Vec<Option<Error>>,
}

/// Every field the pinned client's deserializer needs, including the ones it then ignores: three
/// of them have no `serde(default)` on its side, so leaving them out is a parse error there.
#[derive(Debug, Serialize)]
pub struct StmtResult {
    pub cols: Vec<Col>,
    pub rows: Vec<Vec<Value>>,
    pub affected_row_count: u64,
    pub last_insert_rowid: Option<String>,
    pub rows_read: u64,
    pub rows_written: u64,
    pub query_duration_ms: f64,
}

#[derive(Debug, Serialize)]
pub struct Col {
    pub name: Option<String>,
    pub decltype: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub message: String,
    /// A SQLite-style code (`SQLITE_CONSTRAINT`, …) or one of ours (`PLASMA_CORE_REFUSED`).
    pub code: String,
}

impl Error {
    pub fn new(code: &str, message: impl Into<String>) -> Error {
        Error {
            message: message.into(),
            code: code.to_string(),
        }
    }
}

/// The newline-delimited entries of a cursor response, in the order the client expects them.
///
/// `replication_index` is **not** emitted: the pinned client's `CursorEntry` has no such variant,
/// so a server that sends one is relying on the client stopping before it reads it.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CursorEntry {
    StepBegin {
        step: u32,
        cols: Vec<Col>,
    },
    Row {
        row: Vec<Value>,
    },
    StepEnd {
        affected_row_count: u64,
        last_inserted_rowid: Option<String>,
    },
    StepError {
        step: u32,
        error: Error,
    },
    Error {
        error: String,
    },
}

#[derive(Debug, Serialize)]
pub struct CursorHead {
    pub baton: Option<String>,
    pub base_url: Option<String>,
}
