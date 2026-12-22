//! The check pipeline, rows 1 to 14 of the refusal table in `design/pep.md`: bounds,
//! strict parsing, the trusted key, the signature and the binding. No I/O besides the key
//! store lookup, no clock (`now` is a parameter). The first failing row is the refusal
//! code. Rows 15 to 25 are `gate::admit`, fed with the `Facts` gathered here.

use crate::Request;
use crate::code::Code;
use crate::gate::Facts;
use crate::value::{MAX_SAFE, as_int, as_obj, as_str, get, sha256_hex};
use dos_core::canon::{Value, parse_strict, to_jcs};
use dos_core::fingerprint::{self, FingerprintError};
use dos_core::sign::{Domain, Kid, SignError, Signature, VerifyingKey};
use dos_core::store::KeyStore;
use dos_core::verdict::{self, Verdict};

pub(crate) const MAX_DECISION_BYTES: usize = 64 * 1024;
pub(crate) const MAX_ACTION_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SIGNATURE_CHARS: usize = 128;
pub(crate) const MAX_TOKEN_BYTES: usize = 256;

/// Everything the gate, the effect and the audit entries need, owned, parsed exactly once.
pub(crate) struct Checked {
    pub facts: Facts,
    /// The signed capability ids and the token, for the revocation source (row 21).
    pub revocation_ids: Vec<String>,
    pub tool: String,
    pub payload: Value,
    pub binding: String,
    pub kid: String,
    pub payload_digest: String,
}

pub(crate) fn in_range(now: i64) -> bool {
    (-MAX_SAFE..=MAX_SAFE).contains(&now)
}

fn string_list(v: &Value) -> Option<Vec<String>> {
    let Value::Array(a) = v else { return None };
    a.iter().map(|x| as_str(x).map(str::to_owned)).collect()
}

pub(crate) fn run<K: KeyStore>(keys: &K, req: &Request<'_>, now: i64) -> Result<Checked, Code> {
    // 1, 0: bounds before any parsing
    if req.decision.len() > MAX_DECISION_BYTES
        || req.action.len() > MAX_ACTION_BYTES
        || req.signature.len() > MAX_SIGNATURE_CHARS
        || req.token_id.len() > MAX_TOKEN_BYTES
    {
        return Err(Code::InputTooLarge);
    }
    if !in_range(req.now_unix_ms) {
        return Err(Code::BadTime);
    }
    // 2 to 5: shape of the untrusted decision
    let dvalue = parse_strict(req.decision).map_err(|_| Code::MalformedDecision)?;
    let d = as_obj(&dvalue).ok_or(Code::MalformedDecision)?;
    if get(d, "v").and_then(as_int) != Some(1) {
        return Err(Code::BadVersion);
    }
    let kid_hex = get(d, "kid").and_then(as_str).ok_or(Code::BadKid)?;
    let kid = Kid::from_hex(kid_hex).map_err(|_| Code::BadKid)?;
    let sig = Signature::from_hex(req.signature).map_err(|_| Code::BadSignature)?;
    // 6 to 9: trusted key, strict verify over the JCS bytes, domain `decision`
    let key_bytes = keys
        .verifying_key(kid_hex, now)
        .map_err(|_| Code::KeyStoreUnavailable)?
        .ok_or(Code::UnknownKid)?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| Code::UntrustedKey)?;
    if key.is_conformance_test_key() {
        return Err(Code::UntrustedKey);
    }
    let jcs = to_jcs(&dvalue).map_err(|_| Code::MalformedDecision)?;
    key.verify_with_kid(Domain::Decision, &jcs, &sig, &kid)
        .map_err(|e| match e {
            SignError::KidMismatch => Code::KidMismatch,
            _ => Code::BadSignature,
        })?;
    // 10: signed fields have their types (the signature proves who wrote them, not that
    // they are well formed)
    let issued_at = get(d, "issued_at_ms")
        .and_then(as_int)
        .ok_or(Code::MalformedDecision)?;
    let signed_binding = get(d, "action_binding")
        .and_then(as_str)
        .ok_or(Code::MalformedDecision)?;
    let signed_ref = get(d, "action_ref")
        .and_then(as_str)
        .ok_or(Code::MalformedDecision)?;
    let epoch = match get(d, "epoch") {
        None => 0,
        Some(v) => u64::try_from(as_int(v).ok_or(Code::MalformedDecision)?)
            .map_err(|_| Code::MalformedDecision)?,
    };
    let mut cap_ids = match get(d, "capability_ids") {
        None => Vec::new(),
        Some(v) => string_list(v).ok_or(Code::MalformedDecision)?,
    };
    let transformed = match get(d, "transformed_payload") {
        None => None,
        Some(p @ Value::Object(_)) => Some(p),
        Some(_) => return Err(Code::MalformedDecision),
    };
    let signed_verdict = get(d, "verdict")
        .and_then(as_str)
        .map_or(Verdict::Deny, verdict::parse);
    // 11 to 14: the action is parsed once; its fingerprint must be the signed binding
    let action = parse_strict(req.action).map_err(|_| Code::MalformedAction)?;
    let view = fingerprint::view(&action).map_err(|e| match e {
        FingerprintError::Malformed => Code::MalformedAction,
        FingerprintError::Ambiguous => Code::AmbiguousAction,
    })?;
    if view.binding != signed_binding {
        return Err(Code::BindingMismatch);
    }
    if view.action_ref != signed_ref {
        return Err(Code::ActionRefMismatch);
    }
    // Rows 15 to 25 are decided by `gate::admit`, in table order. What they read from the
    // decision and the action is gathered here: pure lookups, no I/O, no refusal.
    // 17: the presented token is the signed one
    let token = get(d, "token_id").and_then(as_str).unwrap_or("");
    let token_row = if token.is_empty() {
        Some(Code::MissingToken)
    } else if token != req.token_id {
        Some(Code::TokenMismatch)
    } else {
        None
    };
    // 19
    let expires_at = get(d, "token_expires_at_ms").and_then(as_int);
    // 20
    let capability = get(d, "capability").and_then(as_str);
    let tool = capability.map(|c| c.strip_prefix("tool:").unwrap_or(c));
    let capability_row = match (capability, tool) {
        (Some(c), Some(t)) if c == view.capability => {
            if t.is_empty() {
                Some(Code::MalformedAction)
            } else {
                None
            }
        }
        _ => Some(Code::CapabilityMismatch),
    };
    let tool = tool.unwrap_or("");
    // 21: revocation ids; the source is asked by the gate, never the request
    cap_ids.push(token.to_owned());
    // 22
    let contain_ok = get(d, "containment")
        .and_then(as_obj)
        .and_then(|c| get(c, "allowed_tools"))
        .and_then(string_list)
        .is_some_and(|allowed| allowed.iter().any(|t| t == tool));
    // the payload to run and its digest
    let payload = match (transformed, view.payload) {
        (Some(t), _) => t.clone(),
        (None, Some(p)) => p.clone(),
        (None, None) => Value::Object(Vec::new()),
    };
    let (payload_row, payload_digest) = match to_jcs(&payload) {
        Ok(bytes) => (None, sha256_hex(&bytes)),
        Err(_) => (Some(Code::MalformedAction), String::new()),
    };
    Ok(Checked {
        facts: Facts {
            signed: signed_verdict,
            token: token_row,
            issued_at,
            expires_at,
            capability: capability_row,
            epoch,
            contain_ok,
            has_transformed: transformed.is_some(),
            payload: payload_row,
        },
        revocation_ids: cap_ids,
        tool: tool.to_owned(),
        payload,
        binding: view.binding,
        kid: kid_hex.to_owned(),
        payload_digest,
    })
}
