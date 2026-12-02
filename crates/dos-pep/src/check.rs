//! The pure check pipeline: rows 1 to 23 of the refusal table in `design/pep.md`.
//! No I/O besides the three trusted read-only lookups, no clock (`now` is a parameter).
//! The first failing row is the refusal code; nothing leaves without one.

use crate::Request;
use crate::code::Code;
use crate::value::{MAX_SAFE, as_int, as_obj, as_str, get, sha256_hex};
use dos_core::canon::{Value, parse_strict, to_jcs};
use dos_core::fingerprint::{self, FingerprintError};
use dos_core::sign::{Domain, Kid, SignError, Signature, VerifyingKey};
use dos_core::store::{KeyStore, RevocationSource};
use dos_core::verdict::{self, Verdict, compose_with, meet};

pub(crate) const MAX_DECISION_BYTES: usize = 64 * 1024;
pub(crate) const MAX_ACTION_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SIGNATURE_CHARS: usize = 128;
pub(crate) const MAX_TOKEN_BYTES: usize = 256;

/// Everything the effect and the audit entries need, owned, parsed exactly once.
pub(crate) struct Checked {
    pub tool: String,
    pub payload: Value,
    pub verdict: Verdict,
    pub expires_at: i64,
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

/// Rows 15, 16: the signed verdict met with the live authority and evaluators (Lean
/// `final`). An empty evaluator set cannot yield ALLOW without authority: the fold
/// starts at it. `Ok` only for a permitting verdict.
pub(crate) fn effective_verdict(
    signed: Verdict,
    authority: Verdict,
    evaluators: &[Verdict],
) -> Result<Verdict, Code> {
    let effective = meet(signed, compose_with(authority, evaluators.iter().copied()));
    if effective == Verdict::Defer {
        return Err(Code::VerdictDefer);
    }
    if !effective.is_permitting() {
        return Err(Code::VerdictDeny);
    }
    Ok(effective)
}

/// Row 23 (Lean `gate`, E14): a LIMIT from any input (signed verdict, authority or an
/// evaluator) obliges a minimized payload even when a stricter permitting verdict won
/// the meet: the meet keeps one verdict, not every obligation. Returns the signed
/// transformed payload to run with, or `None` for the raw payload, which is possible
/// only when no input is LIMIT.
pub(crate) fn limit_obligation<T>(
    effective: Verdict,
    signed: Verdict,
    authority: Verdict,
    evaluators: &[Verdict],
    transformed: Option<T>,
) -> Result<Option<T>, Code> {
    let limit_owed = signed == Verdict::Limit
        || authority == Verdict::Limit
        || evaluators.contains(&Verdict::Limit);
    if (effective == Verdict::Limit || limit_owed) && transformed.is_none() {
        return Err(Code::LimitWithoutPayload);
    }
    Ok(transformed)
}

pub(crate) fn run<K: KeyStore, R: RevocationSource>(
    keys: &K,
    revs: &R,
    req: &Request<'_>,
    now: i64,
) -> Result<Checked, Code> {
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
    // 15, 16
    let effective = effective_verdict(signed_verdict, req.authority, req.evaluators)?;
    // 17: the presented token is the signed one
    let token = get(d, "token_id").and_then(as_str).unwrap_or("");
    if token.is_empty() {
        return Err(Code::MissingToken);
    }
    if token != req.token_id {
        return Err(Code::TokenMismatch);
    }
    // 18, 19: validity window against the monotone clock
    if issued_at > now {
        return Err(Code::NotYetValid);
    }
    let expires_at = get(d, "token_expires_at_ms")
        .and_then(as_int)
        .ok_or(Code::Expired)?;
    if now >= expires_at {
        return Err(Code::Expired);
    }
    // 20
    let capability = get(d, "capability")
        .and_then(as_str)
        .ok_or(Code::CapabilityMismatch)?;
    if capability != view.capability {
        return Err(Code::CapabilityMismatch);
    }
    let tool = capability.strip_prefix("tool:").unwrap_or(capability);
    if tool.is_empty() {
        return Err(Code::MalformedAction);
    }
    // 21: revocation and epoch from the trusted source, never from the request
    cap_ids.push(token.to_owned());
    if revs
        .any_revoked(&cap_ids, now)
        .map_err(|_| Code::RevocationUnavailable)?
    {
        return Err(Code::Revoked);
    }
    if epoch
        < revs
            .min_epoch(kid_hex)
            .map_err(|_| Code::RevocationUnavailable)?
    {
        return Err(Code::StaleEpoch);
    }
    // 22, 23: obligations
    if effective == Verdict::Contain {
        let allowed = get(d, "containment")
            .and_then(as_obj)
            .and_then(|c| get(c, "allowed_tools"))
            .and_then(string_list)
            .ok_or(Code::ContainNotAllowed)?;
        if !allowed.iter().any(|t| t == tool) {
            return Err(Code::ContainNotAllowed);
        }
    }
    let chosen = limit_obligation(
        effective,
        signed_verdict,
        req.authority,
        req.evaluators,
        transformed,
    )?;
    let payload = match (chosen, view.payload) {
        (Some(t), _) => t.clone(),
        (None, Some(p)) => p.clone(),
        (None, None) => Value::Object(Vec::new()),
    };
    let payload_digest = sha256_hex(&to_jcs(&payload).map_err(|_| Code::MalformedAction)?);
    Ok(Checked {
        tool: tool.to_owned(),
        payload,
        verdict: effective,
        expires_at,
        binding: view.binding,
        kid: kid_hex.to_owned(),
        payload_digest,
    })
}

/// Kani proofs of the pure verdict and obligation rows. Run: `cargo kani -p dos-pep`.
/// Bound: up to 4 evaluators after the authority verdict; every verdict value.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// `a` is at least as restrictive as `b`.
    fn at_least(a: Verdict, b: Verdict) -> bool {
        meet(a, b) == a
    }

    /// Rows 15, 16: the effect can only be reached when every input permits, and the
    /// effective verdict is at least as restrictive as every input.
    #[kani::proof]
    #[kani::unwind(6)]
    fn effect_needs_every_input_permitting() {
        let signed: Verdict = kani::any();
        let authority: Verdict = kani::any();
        let all: [Verdict; 4] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 4);
        let Some(evs) = all.get(..n) else { return };
        let out = effective_verdict(signed, authority, evs);
        match out {
            Ok(v) => {
                assert!(v.is_permitting());
                assert!(signed.is_permitting() && authority.is_permitting());
                assert!(evs.iter().all(|e| e.is_permitting()));
                assert!(at_least(v, signed) && at_least(v, authority));
                assert!(evs.iter().all(|e| at_least(v, *e)));
                // ALLOW needs the authority and the signed verdict to say ALLOW.
                if v == Verdict::Allow {
                    assert!(authority == Verdict::Allow && signed == Verdict::Allow);
                }
            }
            Err(c) => assert!(c == Code::VerdictDefer || c == Code::VerdictDeny),
        }
        kani::cover!(
            out == Ok(Verdict::Allow) && n == 4,
            "ALLOW with 4 evaluators"
        );
        kani::cover!(
            out == Ok(Verdict::Contain) && n == 0,
            "CONTAIN, no evaluators"
        );
        kani::cover!(out == Err(Code::VerdictDefer), "a DEFER is reachable");
        kani::cover!(
            out == Err(Code::VerdictDeny) && n > 0,
            "a DENY via an evaluator"
        );
    }

    /// Row 23 (E14, Lean `raw_needs_no_limit`): once rows 15, 16 pass, the raw payload
    /// runs only if no input is LIMIT; with a LIMIT input and no transformed payload the
    /// call is refused `limit_without_payload`; a transformed payload is passed through.
    #[kani::proof]
    #[kani::unwind(6)]
    fn raw_payload_only_without_limit_input() {
        let signed: Verdict = kani::any();
        let authority: Verdict = kani::any();
        let all: [Verdict; 4] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 4);
        let Some(evs) = all.get(..n) else { return };
        let transformed: Option<u8> = kani::any();
        let Ok(v) = effective_verdict(signed, authority, evs) else {
            return;
        };
        let any_limit = signed == Verdict::Limit
            || authority == Verdict::Limit
            || evs.contains(&Verdict::Limit);
        let out = limit_obligation(v, signed, authority, evs, transformed);
        match out {
            Ok(None) => {
                assert!(!any_limit);
                assert!(v != Verdict::Limit);
                assert!(transformed.is_none());
            }
            Ok(Some(t)) => assert!(transformed == Some(t)),
            Err(c) => {
                assert!(c == Code::LimitWithoutPayload);
                assert!(any_limit);
                assert!(transformed.is_none());
            }
        }
        if any_limit && transformed.is_none() {
            assert!(out == Err(Code::LimitWithoutPayload));
        }
        kani::cover!(out == Ok(None) && n == 4, "raw payload runs, 4 evaluators");
        kani::cover!(
            out.is_err() && v == Verdict::Contain && signed == Verdict::Limit,
            "E14: signed LIMIT against a live CONTAIN is refused"
        );
        kani::cover!(
            out.is_err() && signed != Verdict::Limit && authority != Verdict::Limit,
            "a LIMIT from an evaluator alone is refused"
        );
        kani::cover!(
            out.is_ok() && transformed.is_some() && v == Verdict::Contain && any_limit,
            "a LIMIT input with a transformed payload runs"
        );
    }
}
