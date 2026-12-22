//! REFERENCE: the dos-pep pipeline BEFORE the gate refactor (design/refine-pep.md), kept
//! verbatim so `gate_equivalence.rs` can run the old and the new code on the same inputs.
//! Source: origin/rust/integrate 18cd1e6, crates/dos-pep/src:
//!   value.rs a5de0acd7994bbed28a62ae063323a029227285f, audit.rs c6f1d7257b15a798a40e195450395460cb492db0,
//!   check.rs d6a9a4450e27160abc6020201602e2b668cf0d04, lib.rs cd4338dee73fab1af641ade86fd1866077750fc6 (Permit and Pep only).
//! The ONLY edits: `crate::` paths point at this module or at `dos_pep`'s public types,
//! and lib.rs's module/type declarations that exist in `dos_pep` are not repeated.
//! Do not edit by hand (`rustfmt::skip` keeps the copied text as it was).
#![allow(dead_code, clippy::all)]

#[rustfmt::skip]
pub mod value {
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
}

#[rustfmt::skip]
pub mod audit {
    //! Audit entries: JCS objects built from digests and codes only. The raw token id,
    //! payload and signature never enter the log (checklist: secrets in logs).

    use dos_pep::{Class, Code};
    use super::value::{int, sha256_hex, string};
    use dos_core::canon::{Value, to_jcs};
    use dos_core::store::{AuditReceipt, AuditSink, StoreError};

    /// Digests of the raw inputs, computed before any parsing.
    pub(crate) struct Digests {
        pub decision: String,
        pub action: String,
        pub token: String,
    }

    impl Digests {
        pub(crate) fn of(decision: &[u8], action: &[u8], token: &str) -> Digests {
            Digests {
                decision: sha256_hex(decision),
                action: sha256_hex(action),
                token: sha256_hex(token.as_bytes()),
            }
        }
    }

    fn class_str(c: Class) -> &'static str {
        match c {
            Class::Denied => "denied",
            Class::Deferred => "deferred",
            Class::Indeterminate => "indeterminate",
        }
    }

    fn write<A: AuditSink>(sink: &A, fields: Vec<(&str, Value)>) -> Result<AuditReceipt, StoreError> {
        let obj = Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
        let bytes = to_jcs(&obj).map_err(|_| StoreError::InvalidInput)?;
        sink.append(&bytes)
    }

    pub(crate) fn refused<A: AuditSink>(
        sink: &A,
        code: Code,
        now: i64,
        d: &Digests,
    ) -> Result<AuditReceipt, StoreError> {
        write(
            sink,
            vec![
                ("kind", string("refused")),
                ("code", string(code.as_str())),
                ("class", string(class_str(code.class()))),
                ("now_unix_ms", int(now)),
                ("decision_digest", string(&d.decision)),
                ("action_digest", string(&d.action)),
                ("token_digest", string(&d.token)),
            ],
        )
    }

    pub(crate) fn intent<A: AuditSink>(
        sink: &A,
        c: &super::check::Checked,
        now: i64,
        d: &Digests,
    ) -> Result<AuditReceipt, StoreError> {
        write(
            sink,
            vec![
                ("kind", string("intent")),
                ("now_unix_ms", int(now)),
                ("kid", string(&c.kid)),
                ("tool", string(&c.tool)),
                ("verdict", string(c.verdict.as_str())),
                ("action_binding", string(&c.binding)),
                ("payload_digest", string(&c.payload_digest)),
                ("decision_digest", string(&d.decision)),
                ("action_digest", string(&d.action)),
                ("token_digest", string(&d.token)),
            ],
        )
    }

    pub(crate) fn outcome<A: AuditSink>(
        sink: &A,
        intent_hash: &str,
        executed: bool,
        result: &str,
        code: Option<Code>,
    ) -> Result<AuditReceipt, StoreError> {
        let mut f = vec![
            ("kind", string("outcome")),
            ("intent_hash", string(intent_hash)),
            ("executed", Value::Bool(executed)),
            ("result", string(result)),
        ];
        if let Some(c) = code {
            f.push(("code", string(c.as_str())));
        }
        write(sink, f)
    }

    /// Linear in the number of entries (hash set of completed intents).
    /// Intents (by `entry_hash`) that have no outcome entry: effects whose result is
    /// unknown after a crash. Pure; the caller parses the stored entries.
    pub fn unknown_outcomes(entries: &[Value]) -> Vec<String> {
        use super::value::{as_obj, as_str, get};
        let field = |e: &Value, k: &str| -> Option<String> {
            as_obj(e)
                .and_then(|o| get(o, k))
                .and_then(as_str)
                .map(str::to_owned)
        };
        let done: std::collections::HashSet<String> = entries
            .iter()
            .filter(|e| field(e, "kind").as_deref() == Some("outcome"))
            .filter_map(|e| field(e, "intent_hash"))
            .collect();
        entries
            .iter()
            .filter(|e| field(e, "kind").as_deref() == Some("intent"))
            .filter_map(|e| field(e, "entry_hash"))
            .filter(|h| !done.contains(h))
            .collect()
    }
}

#[rustfmt::skip]
pub mod check {
    //! The pure check pipeline: rows 1 to 23 of the refusal table in `design/pep.md`.
    //! No I/O besides the three trusted read-only lookups, no clock (`now` is a parameter).
    //! The first failing row is the refusal code; nothing leaves without one.

    use dos_pep::Request;
    use dos_pep::Code;
    use super::value::{MAX_SAFE, as_int, as_obj, as_str, get, sha256_hex};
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
        })
    }
}

#[rustfmt::skip]
pub mod pep {
    use super::{audit, check};
    use dos_pep::{Code, Executed, Refusal};
    use audit::Digests;
    use dos_core::canon::Value;
    use dos_core::store::{AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError};
    use dos_core::verdict::Verdict;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicI64, Ordering};
    use dos_pep::Request;

    /// Proof that every check passed. Only the PEP can build one (private fields), so an
    /// effect closure cannot be called from outside (U-MEDIATE at the type level).
    pub struct Permit<'a> {
        tool: &'a str,
        payload: &'a Value,
        token_id: &'a str,
        verdict: Verdict,
    }

    impl Permit<'_> {
        /// The signed tool name.
        pub fn tool(&self) -> &str {
            self.tool
        }
        /// The payload to use: the signed `transformed_payload` if present, else the
        /// payload the fingerprint was computed from. Parsed once, never re-parsed.
        pub fn payload(&self) -> &Value {
            self.payload
        }
        pub fn token_id(&self) -> &str {
            self.token_id
        }
        /// The effective verdict (ALLOW, LIMIT or CONTAIN).
        pub fn verdict(&self) -> Verdict {
            self.verdict
        }
    }

    pub struct Pep<'a, K, R, S, A> {
        keys: &'a K,
        revocations: &'a R,
        spent: &'a S,
        audit: &'a A,
        /// Highest `now` seen. Time never goes backwards for this PEP (U-EXPIRY).
        high_water: AtomicI64,
    }

    impl<'a, K: KeyStore, R: RevocationSource, S: SpentStore, A: AuditSink> Pep<'a, K, R, S, A> {
        pub fn new(keys: &'a K, revocations: &'a R, spent: &'a S, audit: &'a A) -> Self {
            Pep {
                keys,
                revocations,
                spent,
                audit,
                high_water: AtomicI64::new(i64::MIN),
            }
        }

        fn clock(&self, now: i64) -> i64 {
            if !check::in_range(now) {
                return now; // refused as bad_time; must not poison the high-water mark
            }
            self.high_water.fetch_max(now, Ordering::SeqCst).max(now)
        }

        fn refuse(&self, code: Code, now: i64, d: &Digests) -> Refusal {
            let audit = if code == Code::AuditUnavailable {
                Err(StoreError::Unavailable) // the sink just failed; do not pretend otherwise
            } else {
                audit::refused(self.audit, code, now, d)
            };
            Refusal { code, audit }
        }

        pub fn execute<T, E, F>(&self, req: &Request<'_>, effect: F) -> Result<Executed<T, E>, Refusal>
        where
            F: FnOnce(Permit<'_>) -> Result<T, E>,
        {
            let digests = Digests::of(req.decision, req.action, req.token_id);
            let now = self.clock(req.now_unix_ms);
            let checked = check::run(self.keys, self.revocations, req, now)
                .map_err(|code| self.refuse(code, now, &digests))?;
            let intent = audit::intent(self.audit, &checked, now, &digests)
                .map_err(|_| self.refuse(Code::AuditUnavailable, now, &digests))?;
            match self.spent.try_spend(req.token_id, checked.expires_at) {
                Ok(Spend::First) => {}
                other => {
                    let code = match other {
                        Ok(_) => Code::AlreadySpent,
                        Err(StoreError::InvalidInput) => Code::BadTokenId,
                        Err(StoreError::Unavailable) => Code::SpentStoreUnavailable,
                    };
                    let audit =
                        audit::outcome(self.audit, &intent.entry_hash, false, "not_run", Some(code));
                    return Err(Refusal { code, audit });
                }
            }
            let permit = Permit {
                tool: &checked.tool,
                payload: &checked.payload,
                token_id: req.token_id,
                verdict: checked.verdict,
            };
            match catch_unwind(AssertUnwindSafe(|| effect(permit))) {
                Ok(result) => {
                    let class = if result.is_ok() { "ok" } else { "error" };
                    let outcome = audit::outcome(self.audit, &intent.entry_hash, true, class, None);
                    Ok(Executed {
                        result,
                        intent,
                        outcome,
                    })
                }
                Err(_) => {
                    let code = Code::EffectPanicked;
                    let audit = audit::outcome(self.audit, &intent.entry_hash, true, "panicked", None);
                    Err(Refusal { code, audit })
                }
            }
        }
    }
}
