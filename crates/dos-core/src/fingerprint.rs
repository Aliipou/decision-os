//! Action fingerprint: the one definition of what a decision is bound to.
//!
//! Oracle `kernel.action_fingerprint`: SHA-256 hex of the JCS of
//! `{actor, capability, action_purpose, data_labels (sorted), action_ref, payload}`.
//! An empty `capability` falls back to `tool:<tool>`; a `capability` that disagrees
//! with a non-empty `tool` is refused. `nonce` wins over `action_ref`.

use crate::canon::{Value, to_jcs};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Why an action has no fingerprint. Both mean: refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintError {
    /// Not an object, a field of the wrong type, or not canonicalizable.
    Malformed,
    /// `capability` and `tool` name different things.
    Ambiguous,
}

/// What a PEP needs from a parsed action.
#[derive(Debug)]
pub struct ActionView<'v> {
    pub capability: String,
    pub action_ref: &'v str,
    /// `None` is the empty object (a missing or null payload).
    pub payload: Option<&'v Value>,
    /// The fingerprint: SHA-256 hex of the normalized action.
    pub binding: String,
}

fn get<'a>(obj: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn as_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

fn opt_str<'v>(obj: &'v [(String, Value)], key: &str) -> Result<&'v str, FingerprintError> {
    match get(obj, key) {
        None | Some(Value::Null) => Ok(""),
        Some(v) => as_str(v).ok_or(FingerprintError::Malformed),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    crate::sign::hex_encode(&Sha256::digest(bytes))
}

fn string(s: &str) -> Value {
    Value::String(s.to_string())
}

/// The decision's `context_digest`: binds the policy context that is not part of the action
/// (today the hints a policy was asked with; purpose and labels are in the fingerprint).
/// `None` for an empty context, so a decision minted without one carries no member and its
/// bytes are unchanged. Otherwise SHA-256 hex of the JCS of `{"hints": <hints, sorted>}`
/// (sorted like `data_labels`, duplicates kept). The kernel signs it and the PEP recomputes
/// it from the hints of the call being executed.
/// `Err(Malformed)` if the context cannot be canonicalized (refuse).
pub fn context_digest<S: AsRef<str>>(hints: &[S]) -> Result<Option<String>, FingerprintError> {
    if hints.is_empty() {
        return Ok(None);
    }
    let mut sorted: Vec<&str> = hints.iter().map(AsRef::as_ref).collect();
    sorted.sort_unstable();
    let ctx = Value::Object(alloc::vec![(
        "hints".to_string(),
        Value::Array(sorted.into_iter().map(string).collect()),
    )]);
    let jcs = to_jcs(&ctx).map_err(|_| FingerprintError::Malformed)?;
    Ok(Some(sha256_hex(&jcs)))
}

/// Parses `action` and computes its fingerprint.
pub fn view(action: &Value) -> Result<ActionView<'_>, FingerprintError> {
    let Value::Object(obj) = action else {
        return Err(FingerprintError::Malformed);
    };
    let actor = opt_str(obj, "actor")?;
    let purpose = opt_str(obj, "action_purpose")?;
    let capability = opt_str(obj, "capability")?;
    let tool = opt_str(obj, "tool")?;
    let nonce = opt_str(obj, "nonce")?;
    let aref = opt_str(obj, "action_ref")?;
    let mut labels: Vec<&str> = match get(obj, "data_labels") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|l| as_str(l).ok_or(FingerprintError::Malformed))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(FingerprintError::Malformed),
    };
    labels.sort_unstable();
    let payload = match get(obj, "payload") {
        None | Some(Value::Null) => None,
        Some(p @ Value::Object(_)) => Some(p),
        Some(_) => return Err(FingerprintError::Malformed),
    };
    let derived = alloc::format!("tool:{tool}");
    let cap = if capability.is_empty() {
        derived.as_str()
    } else {
        capability
    };
    if !capability.is_empty() && !tool.is_empty() && capability != derived {
        return Err(FingerprintError::Ambiguous);
    }
    let action_ref = if nonce.is_empty() { aref } else { nonce };
    let empty = Value::Object(Vec::new());
    let normalized = Value::Object(alloc::vec![
        ("actor".to_string(), string(actor)),
        ("capability".to_string(), string(cap)),
        ("action_purpose".to_string(), string(purpose)),
        (
            "data_labels".to_string(),
            Value::Array(labels.into_iter().map(string).collect()),
        ),
        ("action_ref".to_string(), string(action_ref)),
        ("payload".to_string(), payload.unwrap_or(&empty).clone()),
    ]);
    let jcs = to_jcs(&normalized).map_err(|_| FingerprintError::Malformed)?;
    Ok(ActionView {
        capability: cap.to_string(),
        action_ref,
        payload,
        binding: sha256_hex(&jcs),
    })
}
