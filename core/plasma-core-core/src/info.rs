// SPDX-License-Identifier: AGPL-3.0-only

//! A-139 S2: `/v1/info`, the backend says what it is.
//!
//! The op is unsigned and read-only. The component answers it before the request body is read
//! and before any bus state is touched: no nonce, no counter row, no flush, no timer. So a
//! readiness probe can call it, and so can the swap driver during a quiesce. Health is the HTTP
//! status: the component answers only after the deployment config has loaded and the store has
//! opened and passed its schema gate, so 200 means "a real request would get a store"; a fault
//! before that is the usual fixed-label refusal (Q3-12). The answer is never gated by a quiesce.
//!
//! POST answers CBOR like every other op. GET (info only) answers JSON with the same keys: the
//! swap driver is Go stdlib only, and a read-only unsigned answer loses nothing as JSON. Keys:
//!
//! | key | value |
//! |---|---|
//! | `crate_version` | the workspace version (S22: one version everywhere) |
//! | `wire_major` | [`plasma_core_crypto::PROTOCOL_VERSION`] |
//! | `bus_id` | the deployment's `bus_id` |
//! | `slot` | `blue`, `green`, or null when unset |
//! | `store_schema` | [`plasma_core_store::sql::SCHEMA_V`], the schema the store gate enforces |
//! | `quiesced` | true while a quiesce of this slot is in force |
//! | `quiesce_until` | the quiesce's end (unix seconds), or null when none is in force |
//! | `build` | the build id baked in at compile time (`PLASMA_CORE_BUILD`), or null |
//!
//! A null `build` is never a match: the driver's blue/green identity check fails closed on it,
//! so the release pipeline must set `PLASMA_CORE_BUILD`.

use crate::bus::Response;
use ciborium::Value;

/// The ops the component answers on GET as well as POST: a Kubernetes `httpGet` probe cannot
/// POST, and a Spin pod has no exec probe.
pub const GET_OPS: &[&str] = &["info"];

/// The build id, when the build set `PLASMA_CORE_BUILD`.
pub const BUILD: Option<&str> = option_env!("PLASMA_CORE_BUILD");

/// What a backend is, as `/v1/info` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub bus_id: String,
    pub slot: Option<String>,
    /// The end of this slot's quiesce, when one is in force.
    pub quiesce_until: Option<i64>,
}

impl Info {
    /// `quiesce_until` is the end of this slot's quiesce row, if any; a row whose end is not
    /// after `now` has expired and reads as no quiesce.
    pub fn new(bus_id: &str, slot: Option<&str>, quiesce_until: Option<i64>, now: i64) -> Info {
        Info {
            bus_id: bus_id.to_string(),
            slot: slot.map(str::to_string),
            quiesce_until: quiesce_until.filter(|&u| u > now),
        }
    }

    /// The answer as the POST (CBOR) envelope carries it.
    pub fn response(&self) -> Response {
        let text = |s: &str| Value::Text(s.into());
        let opt = |s: Option<&str>| s.map_or(Value::Null, text);
        Response::result(Value::Map(vec![
            (text("crate_version"), text(env!("CARGO_PKG_VERSION"))),
            (text("wire_major"), Value::Integer(plasma_core_crypto::PROTOCOL_VERSION.into())),
            (text("bus_id"), text(&self.bus_id)),
            (text("slot"), opt(self.slot.as_deref())),
            (text("store_schema"), Value::Integer(plasma_core_store::sql::SCHEMA_V.into())),
            (text("quiesced"), Value::Bool(self.quiesce_until.is_some())),
            (text("quiesce_until"), self.quiesce_until.map_or(Value::Null, |u| Value::Integer(u.into()))),
            (text("build"), opt(BUILD)),
        ]))
    }

    /// The answer as GET carries it: the same keys and values, as one JSON object.
    pub fn json(&self) -> Vec<u8> {
        serde_json::json!({
            "crate_version": env!("CARGO_PKG_VERSION"),
            "wire_major": plasma_core_crypto::PROTOCOL_VERSION,
            "bus_id": self.bus_id,
            "slot": self.slot,
            "store_schema": plasma_core_store::sql::SCHEMA_V,
            "quiesced": self.quiesce_until.is_some(),
            "quiesce_until": self.quiesce_until,
            "build": BUILD,
        })
        .to_string()
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_map::status_for;

    fn answer(bus_id: &str, slot: Option<&str>, until: Option<i64>, now: i64) -> Response {
        Info::new(bus_id, slot, until, now).response()
    }

    fn field<'a>(r: &'a Response, k: &str) -> &'a Value {
        let Value::Map(m) = &r.body else { panic!("not a map") };
        let hits: Vec<_> = m.iter().filter(|(key, _)| *key == Value::Text(k.into())).collect();
        assert_eq!(hits.len(), 1, "{k} once");
        &hits[0].1
    }

    /// S2: every field the driver checks is there, by name, with the right value.
    #[test]
    fn info_reports_what_the_backend_is() {
        let r = answer("bus-1", Some("green"), None, 100);
        assert!(r.ok);
        assert_eq!(status_for(&r), 200);
        assert_eq!(field(&r, "crate_version"), &Value::Text(env!("CARGO_PKG_VERSION").into()));
        assert_eq!(field(&r, "wire_major"), &Value::Integer(1.into()));
        assert_eq!(field(&r, "bus_id"), &Value::Text("bus-1".into()));
        assert_eq!(field(&r, "slot"), &Value::Text("green".into()));
        assert_eq!(field(&r, "store_schema"), &Value::Integer(plasma_core_store::sql::SCHEMA_V.into()));
        assert_eq!(field(&r, "quiesced"), &Value::Bool(false));
        assert_eq!(field(&r, "quiesce_until"), &Value::Null);
        let Value::Map(m) = &r.body else { unreachable!() };
        assert_eq!(m.len(), 8, "no field beyond the documented eight");
    }

    /// A-161: the wire major is the crate's MAJOR, so the two can never disagree in a release.
    #[test]
    fn wire_major_is_the_crate_major() {
        let major: u64 = env!("CARGO_PKG_VERSION").split('.').next().unwrap().parse().unwrap();
        assert_eq!(major, plasma_core_crypto::PROTOCOL_VERSION);
    }

    /// An unset slot is null, never a guessed default.
    #[test]
    fn unset_slot_is_null() {
        assert_eq!(field(&answer("b", None, None, 0), "slot"), &Value::Null);
    }

    /// A quiesce row in force shows; one whose end has come reads as none (it expired).
    #[test]
    fn quiesce_shows_until_it_expires() {
        let r = answer("b", Some("blue"), Some(130), 100);
        assert_eq!(field(&r, "quiesced"), &Value::Bool(true));
        assert_eq!(field(&r, "quiesce_until"), &Value::Integer(130.into()));
        for now in [130, 131] {
            let r = answer("b", Some("blue"), Some(130), now);
            assert_eq!(field(&r, "quiesced"), &Value::Bool(false), "now={now}");
            assert_eq!(field(&r, "quiesce_until"), &Value::Null, "now={now}");
        }
    }

    /// The answer is canonical CBOR in the usual {1: ok, 2: body} envelope, and decodes back.
    #[test]
    fn answer_round_trips_as_cbor() {
        let bytes = answer("b", Some("blue"), Some(5), 1).to_cbor();
        let v: Value = ciborium::from_reader(&bytes[..]).unwrap();
        let Value::Map(m) = v else { panic!("envelope") };
        assert_eq!(m[0], (Value::Integer(1.into()), Value::Bool(true)));
    }

    /// GET's JSON carries the same eight keys and values as POST's CBOR, nothing more.
    #[test]
    fn json_matches_cbor_key_for_key() {
        for info in [Info::new("bus-1", Some("blue"), Some(9), 1), Info::new("b", None, None, 1)] {
            let j: serde_json::Value = serde_json::from_slice(&info.json()).unwrap();
            let obj = j.as_object().unwrap();
            let r = info.response();
            let Value::Map(m) = &r.body else { unreachable!() };
            assert_eq!(obj.len(), m.len());
            for (k, v) in m {
                let Value::Text(k) = k else { panic!("text keys") };
                let want = match v {
                    Value::Text(s) => serde_json::json!(s),
                    Value::Integer(i) => serde_json::json!(i128::from(*i) as i64),
                    Value::Bool(b) => serde_json::json!(b),
                    Value::Null => serde_json::Value::Null,
                    other => panic!("{k}: unexpected {other:?}"),
                };
                assert_eq!(obj.get(k), Some(&want), "{k}");
            }
        }
    }

    /// Only info answers a GET.
    #[test]
    fn only_info_answers_get() {
        assert_eq!(GET_OPS, &["info"]);
    }
}
