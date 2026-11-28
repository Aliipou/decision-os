//! Action fingerprint (private copy; `dos_core::fingerprint` is still a stub).
//!
//! Oracle `kernel.action_fingerprint`: SHA-256 hex of the JCS of
//! `{actor, capability, action_purpose, data_labels (sorted), action_ref, payload}`.
//! Replace with `dos_core::fingerprint` when that task lands.

use crate::code::Code;
use crate::value::{as_obj, as_str, get, sha256_hex, string};
use dos_core::canon::{Value, to_jcs};

/// What the PEP needs from a parsed action.
pub(crate) struct ActionView<'v> {
    pub capability: String,
    pub action_ref: &'v str,
    /// `None` is the empty object (a missing or null payload).
    pub payload: Option<&'v Value>,
    pub binding: String,
}

fn opt_str<'v>(obj: &'v [(String, Value)], key: &str) -> Result<&'v str, Code> {
    match get(obj, key) {
        None | Some(Value::Null) => Ok(""),
        Some(v) => as_str(v).ok_or(Code::MalformedAction),
    }
}

pub(crate) fn view(action: &Value) -> Result<ActionView<'_>, Code> {
    let obj = as_obj(action).ok_or(Code::MalformedAction)?;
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
            .map(|l| as_str(l).ok_or(Code::MalformedAction))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(Code::MalformedAction),
    };
    labels.sort_unstable();
    let payload = match get(obj, "payload") {
        None | Some(Value::Null) => None,
        Some(p @ Value::Object(_)) => Some(p),
        Some(_) => return Err(Code::MalformedAction),
    };
    let derived = format!("tool:{tool}");
    // The oracle's `or`: an empty capability falls back to the tool.
    let cap = if capability.is_empty() {
        derived.as_str()
    } else {
        capability
    };
    if !capability.is_empty() && !tool.is_empty() && capability != derived {
        return Err(Code::AmbiguousAction);
    }
    let action_ref = if !nonce.is_empty() { nonce } else { aref };
    let empty = Value::Object(Vec::new());
    let normalized = Value::Object(vec![
        ("actor".into(), string(actor)),
        ("capability".into(), string(cap)),
        ("action_purpose".into(), string(purpose)),
        (
            "data_labels".into(),
            Value::Array(labels.into_iter().map(string).collect()),
        ),
        ("action_ref".into(), string(action_ref)),
        ("payload".into(), payload.unwrap_or(&empty).clone()),
    ]);
    let jcs = to_jcs(&normalized).map_err(|_| Code::MalformedAction)?;
    Ok(ActionView {
        capability: cap.to_owned(),
        action_ref,
        payload,
        binding: sha256_hex(&jcs),
    })
}
