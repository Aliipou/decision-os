//! The canonical request a consent is about.
//!
//! The fields are exactly the ones `dos_core::fingerprint` binds (actor, capability, purpose,
//! sorted data labels, action reference, payload); nothing else of the action is read. So a
//! field the requester or a model adds (a `description`, a `reason`, an `explanation`) can
//! never reach the human's screen: it is not in the canonical request.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{Value, to_jcs};
use dos_core::fingerprint;
use sha2::{Digest, Sha256};

use crate::error::Refusal;

/// The canonical request: the fingerprinted fields only.
#[derive(Clone, Debug, PartialEq)]
pub struct Canonical {
    pub actor: String,
    pub capability: String,
    pub purpose: String,
    /// Sorted, as in the fingerprint.
    pub labels: Vec<String>,
    /// `nonce` if present, else `action_ref`, as in the fingerprint.
    pub action_ref: String,
    /// `None` is the empty object.
    pub payload: Value,
    /// The kernel fingerprint (`dos_core::fingerprint::view(..).binding`), lowercase hex.
    pub fingerprint: String,
    /// The fingerprint of the request without its action reference: what a standing consent
    /// binds (the same call repeated under new references).
    pub scope: String,
}

fn get<'a>(obj: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn opt_str(obj: &[(String, Value)], key: &str) -> Result<String, Refusal> {
    match get(obj, key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(Refusal::MalformedRequest),
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    dos_core::sign::hex_encode(&Sha256::digest(bytes))
}

fn s(x: &str) -> Value {
    Value::String(x.to_string())
}

impl Canonical {
    /// Parses `action` with the fingerprint's rules. Any action the fingerprint refuses is
    /// refused here.
    pub fn from_action(action: &Value) -> Result<Canonical, Refusal> {
        let view = fingerprint::view(action).map_err(|_| Refusal::MalformedRequest)?;
        let Value::Object(obj) = action else {
            return Err(Refusal::MalformedRequest);
        };
        let actor = opt_str(obj, "actor")?;
        let purpose = opt_str(obj, "action_purpose")?;
        let mut labels: Vec<String> = match get(obj, "data_labels") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|l| match l {
                    Value::String(x) => Ok(x.clone()),
                    _ => Err(Refusal::MalformedRequest),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(Refusal::MalformedRequest),
        };
        labels.sort_unstable();
        let payload = view
            .payload
            .cloned()
            .unwrap_or_else(|| Value::Object(Vec::new()));
        let scope_obj = Value::Object(alloc::vec![
            ("consent_scope".to_string(), s("v1")),
            ("actor".to_string(), s(&actor)),
            ("capability".to_string(), s(&view.capability)),
            ("action_purpose".to_string(), s(&purpose)),
            (
                "data_labels".to_string(),
                Value::Array(labels.iter().map(|l| s(l)).collect()),
            ),
            ("payload".to_string(), payload.clone()),
        ]);
        let scope = sha256_hex(&to_jcs(&scope_obj).map_err(|_| Refusal::MalformedRequest)?);
        Ok(Canonical {
            actor,
            capability: view.capability,
            purpose,
            labels,
            action_ref: view.action_ref.to_string(),
            payload,
            fingerprint: view.binding,
            scope,
        })
    }
}
