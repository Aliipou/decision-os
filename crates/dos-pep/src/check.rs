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
    pub live: Live,
}

pub(crate) fn in_range(now: i64) -> bool {
    (-MAX_SAFE..=MAX_SAFE).contains(&now)
}

fn string_list(v: &Value) -> Option<Vec<String>> {
    let Value::Array(a) = v else { return None };
    a.iter().map(|x| as_str(x).map(str::to_owned)).collect()
}

pub(crate) fn run<K: KeyStore, R: RevocationSource>(
    keys: &K,
    revs: &R,
    req: &Request<'_>,
    now: i64,
    context: Option<&str>,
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
    let principals = match get(d, "principals") {
        None => Vec::new(),
        Some(v) => string_list(v).ok_or(Code::MalformedDecision)?,
    };
    let transformed = match get(d, "transformed_payload") {
        None => None,
        Some(p @ Value::Object(_)) => Some(p),
        Some(_) => return Err(Code::MalformedDecision),
    };
    let signed_context = match get(d, "context_digest") {
        None => None,
        Some(v) => Some(as_str(v).ok_or(Code::MalformedDecision)?),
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
    // 14a: the policy context (hints) the decision was reached under is this call's
    if signed_context != context {
        return Err(Code::ContextMismatch);
    }
    // 15, 16: signed verdict met with the live authority and evaluators. An empty
    // evaluator set cannot yield ALLOW without authority: the fold starts at it.
    let effective = meet(
        signed_verdict,
        compose_with(req.authority, req.evaluators.iter().copied()),
    );
    if effective == Verdict::Defer {
        return Err(Code::VerdictDefer);
    }
    if !effective.is_permitting() {
        return Err(Code::VerdictDeny);
    }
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
    let live = Live {
        cap_ids,
        principals,
        kid: kid_hex.to_owned(),
        epoch,
    };
    live.check(revs, now)?;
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
    // A LIMIT from any input obliges a minimized payload even when a stricter permitting
    // verdict won the meet (E14): the meet keeps one verdict, not every obligation.
    let limit_owed = signed_verdict == Verdict::Limit
        || req.authority == Verdict::Limit
        || req.evaluators.contains(&Verdict::Limit);
    if (effective == Verdict::Limit || limit_owed) && transformed.is_none() {
        return Err(Code::LimitWithoutPayload);
    }
    let payload = match (transformed, view.payload) {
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
        live,
    })
}

/// What row 21 asks the revocation source, kept so the PEP can ask again after the spend.
pub(crate) struct Live {
    /// The signed capability ids, then the token id.
    pub cap_ids: Vec<String>,
    /// The signed principal kids (issuers and subjects of the chain); may be empty.
    pub principals: Vec<String>,
    pub kid: String,
    pub epoch: u64,
}

impl Live {
    /// Row 21: no id revoked, no principal disqualified, epoch not below the minimum.
    /// Every source error is `RevocationUnavailable` (fail closed, including stale state
    /// behind `dos_core::store::StalenessBound`).
    pub(crate) fn check<R: RevocationSource>(&self, revs: &R, now: i64) -> Result<(), Code> {
        if revs
            .any_revoked(&self.cap_ids, now)
            .map_err(|_| Code::RevocationUnavailable)?
        {
            return Err(Code::Revoked);
        }
        if !self.principals.is_empty()
            && revs
                .any_disqualified(&self.principals, now)
                .map_err(|_| Code::RevocationUnavailable)?
        {
            return Err(Code::Disqualified);
        }
        if self.epoch
            < revs
                .min_epoch(&self.kid)
                .map_err(|_| Code::RevocationUnavailable)?
        {
            return Err(Code::StaleEpoch);
        }
        Ok(())
    }
}
