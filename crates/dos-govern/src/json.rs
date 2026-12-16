//! Strict JSON access over `dos_core::canon::Value`: exact field sets (an unknown or a
//! missing field refuses), exact types, integers only in the safe range.

use dos_core::canon::{self, Number, Value};
use dos_core::sign::hex_decode_array;

use crate::GovError;

/// 2^53 - 1: every integer of the wire format is exactly representable.
pub const MAX_SAFE: i64 = 9_007_199_254_740_991;
/// Bounds every list read from the wire.
pub const MAX_LIST: usize = 4096;

pub fn parse(bytes: &[u8]) -> Result<Value, GovError> {
    canon::parse_strict(bytes).map_err(|_| GovError::Malformed("json"))
}

pub fn jcs(v: &Value) -> Result<Vec<u8>, GovError> {
    canon::to_jcs(v).map_err(|_| GovError::Malformed("jcs"))
}

pub struct Obj<'a>(&'a [(String, Value)]);

/// The object `v` with exactly the fields `required` plus any of `optional`.
pub fn object<'a>(
    v: &'a Value,
    required: &[&str],
    optional: &[&str],
    what: &'static str,
) -> Result<Obj<'a>, GovError> {
    let Value::Object(fields) = v else {
        return Err(GovError::Malformed(what));
    };
    for (k, _) in fields {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(GovError::Malformed(what));
        }
    }
    for r in required {
        if !fields.iter().any(|(k, _)| k == r) {
            return Err(GovError::Malformed(what));
        }
    }
    Ok(Obj(fields))
}

impl<'a> Obj<'a> {
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn req(&self, key: &str, what: &'static str) -> Result<&'a Value, GovError> {
        self.get(key).ok_or(GovError::Malformed(what))
    }
    pub fn str(&self, key: &str, what: &'static str) -> Result<&'a str, GovError> {
        as_str(self.req(key, what)?, what)
    }
    pub fn i64(&self, key: &str, what: &'static str) -> Result<i64, GovError> {
        as_i64(self.req(key, what)?, what)
    }
    pub fn u64(&self, key: &str, what: &'static str) -> Result<u64, GovError> {
        as_u64(self.req(key, what)?, what)
    }
    pub fn arr(&self, key: &str, what: &'static str) -> Result<&'a [Value], GovError> {
        as_arr(self.req(key, what)?, what)
    }
    pub fn hex32(&self, key: &str, what: &'static str) -> Result<[u8; 32], GovError> {
        hex_decode_array::<32>(self.str(key, what)?).map_err(|_| GovError::Malformed(what))
    }
}

pub fn as_str<'a>(v: &'a Value, what: &'static str) -> Result<&'a str, GovError> {
    match v {
        Value::String(s) => Ok(s),
        _ => Err(GovError::Malformed(what)),
    }
}

pub fn as_arr<'a>(v: &'a Value, what: &'static str) -> Result<&'a [Value], GovError> {
    match v {
        Value::Array(a) if a.len() <= MAX_LIST => Ok(a),
        _ => Err(GovError::Malformed(what)),
    }
}

pub fn as_i64(v: &Value, what: &'static str) -> Result<i64, GovError> {
    let Value::Number(n) = v else {
        return Err(GovError::Malformed(what));
    };
    let f = n.get();
    if f.fract() != 0.0 || f.abs() > MAX_SAFE as f64 {
        return Err(GovError::Malformed(what));
    }
    Ok(f as i64)
}

pub fn as_u64(v: &Value, what: &'static str) -> Result<u64, GovError> {
    let i = as_i64(v, what)?;
    u64::try_from(i).map_err(|_| GovError::Malformed(what))
}

pub fn num(i: i64) -> Value {
    // Every value this crate writes is checked to be within MAX_SAFE first; anything else
    // becomes null, which every reader refuses (fail closed).
    Number::new(i as f64)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

pub fn unum(u: u64) -> Value {
    num(i64::try_from(u).unwrap_or(i64::MAX))
}

pub fn s(x: &str) -> Value {
    Value::String(x.to_owned())
}

pub fn obj(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

pub fn u64_list(v: &Value, what: &'static str) -> Result<Vec<u64>, GovError> {
    as_arr(v, what)?.iter().map(|x| as_u64(x, what)).collect()
}

pub fn u64_values(xs: &[u64]) -> Value {
    Value::Array(xs.iter().map(|x| unum(*x)).collect())
}

/// Refuses an integer outside the safe range when writing.
pub fn check_safe(i: i64, what: &'static str) -> Result<i64, GovError> {
    if i.unsigned_abs() > MAX_SAFE as u64 {
        Err(GovError::Malformed(what))
    } else {
        Ok(i)
    }
}
