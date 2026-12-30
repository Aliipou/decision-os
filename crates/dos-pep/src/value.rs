//! Small accessors over `dos_core::canon::Value`. No indexing, no panics.

use dos_core::canon::{Number, Value};
use sha2::{Digest, Sha256};

/// Largest integer a JSON number carries exactly (2^53 - 1).
pub(crate) const MAX_SAFE: i64 = 9_007_199_254_740_991;

pub(crate) fn get<'a>(obj: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub(crate) fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

pub(crate) fn as_obj(v: &Value) -> Option<&[(String, Value)]> {
    match v {
        Value::Object(o) => Some(o),
        _ => None,
    }
}

/// An exact integer in [-(2^53-1), 2^53-1], else `None`.
pub(crate) fn as_int(v: &Value) -> Option<i64> {
    let Value::Number(n) = v else { return None };
    let f = n.get();
    if f.fract() != 0.0 || f.abs() > MAX_SAFE as f64 {
        return None;
    }
    Some(f as i64)
}

pub(crate) fn int(i: i64) -> Value {
    Number::new(i as f64).map_or(Value::Null, Value::Number)
}

pub(crate) fn string(s: &str) -> Value {
    Value::String(s.to_owned())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    dos_core::sign::hex_encode(&Sha256::digest(bytes))
}
