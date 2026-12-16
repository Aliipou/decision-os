//! The `executor` area (`design/pep.md` refusal table).
//!
//! One `Pep::execute` call. Time is `now_unix_ms` (and optional `prior_now_unix_ms`,
//! which only advances this call's high-water mark). The adapter does not read a clock.
//!
//! When `signature` is omitted, the decision is signed with the fixed test seed
//! `[7u8; 32]` under domain `decision`. That seed is not the RFC 8032 TEST 1 key.
//! A store key equal to the TEST 1 key is `untrusted_key`, as in `dos-pep`.
//!
//! `{"op":"execute","decision","action","token_id","now_unix_ms", ...}` ->
//! `{"ok":{"effect","outcome_audit","payload","tool","verdict"}}` or `{"error":"<code>"}`.

use dos_conformance::json::Json;
use dos_conformance::protocol::Output;
use dos_core::canon::{canonicalize, to_jcs};
use dos_core::sign::{Domain, SignError, SigningKey, hex_decode_array};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::{self, Verdict};
use dos_pep::{Pep, Request};

const FIXED_SEED: [u8; 32] = [7u8; 32];
const OTHER_SEED: [u8; 32] = [8u8; 32];
const RFC8032_TEST1_SECRET: &str =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

const KEYS: &[&str] = &[
    "op",
    "decision",
    "action",
    "token_id",
    "now_unix_ms",
    "authority",
    "evaluators",
    "signature",
    "key",
    "revoked",
    "min_epoch",
    "revocation",
    "spent",
    "audit",
    "effect",
    "prior_now_unix_ms",
];

fn invalid() -> Output {
    Output::Error("invalid_input".into())
}

fn fixed_signing() -> SigningKey {
    SigningKey::from_bytes(&FIXED_SEED)
}

pub(crate) fn fixed_kid() -> String {
    fixed_signing().kid().to_hex()
}

fn conformance_public() -> Result<[u8; 32], SignError> {
    let secret = hex_decode_array::<32>(RFC8032_TEST1_SECRET)?;
    Ok(SigningKey::from_bytes(&secret).verifying_key().to_bytes())
}

#[derive(Clone, Copy)]
enum KeyMode {
    Trusted,
    Unavailable,
    Unknown,
    ConformanceTest,
    Other,
}

struct Keys {
    mode: KeyMode,
    trusted: [u8; 32],
    other: [u8; 32],
    test: [u8; 32],
    kid: String,
}

impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        match self.mode {
            KeyMode::Unavailable => Err(StoreError::Unavailable),
            KeyMode::Unknown => Ok(None),
            KeyMode::Trusted => {
                if kid == self.kid {
                    Ok(Some(self.trusted))
                } else {
                    Ok(None)
                }
            }
            KeyMode::Other => Ok(Some(self.other)),
            KeyMode::ConformanceTest => Ok(Some(self.test)),
        }
    }
}

struct Rev {
    fail: bool,
    fail_epoch: bool,
    revoked: Vec<String>,
    min_epoch: u64,
}

impl RevocationSource for Rev {
    fn any_revoked(&self, ids: &[String], _now: i64) -> Result<bool, StoreError> {
        if self.fail {
            return Err(StoreError::Unavailable);
        }
        Ok(ids.iter().any(|id| self.revoked.iter().any(|r| r == id)))
    }
    fn min_epoch(&self, _root: &str) -> Result<u64, StoreError> {
        if self.fail_epoch {
            return Err(StoreError::Unavailable);
        }
        Ok(self.min_epoch)
    }
}

struct Spent {
    mode: SpentMode,
}

#[derive(Clone, Copy)]
enum SpentMode {
    First,
    Already,
    Unavailable,
    Invalid,
}

impl SpentStore for Spent {
    fn try_spend(&self, _id: &str, _exp: i64) -> Result<Spend, StoreError> {
        match self.mode {
            SpentMode::First => Ok(Spend::First),
            SpentMode::Already => Ok(Spend::AlreadySpent),
            SpentMode::Unavailable => Err(StoreError::Unavailable),
            SpentMode::Invalid => Err(StoreError::InvalidInput),
        }
    }
}

struct Audit {
    fail: bool,
}

impl AuditSink for Audit {
    fn append(&self, _entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        if self.fail {
            return Err(StoreError::Unavailable);
        }
        Ok(AuditReceipt {
            seq: 0,
            entry_hash: "00".repeat(32),
        })
    }
}

#[derive(Clone, Copy)]
enum EffectKind {
    Ok,
    Error,
    Panic,
}

struct Ran {
    tool: String,
    verdict: &'static str,
    payload: String,
}

/// The panic is the vector stimulus. `Pep::execute` catches it and returns
/// `effect_panicked` without running a second effect.
#[allow(clippy::panic)]
fn stimulus_panic<T>() -> T {
    panic!("executor conformance stimulus");
}

fn text(input: &Json, key: &str) -> Option<String> {
    input.get(key).and_then(Json::as_string)
}

fn i64_value(v: &Json) -> Option<i64> {
    match v {
        Json::Number(n) => n.lexeme().parse().ok(),
        _ => None,
    }
}

fn u64_value(v: &Json) -> Option<u64> {
    match v {
        Json::Number(n) => n.lexeme().parse().ok(),
        _ => None,
    }
}

fn verdict_word(s: &str) -> Option<Verdict> {
    match s {
        "ALLOW" | "LIMIT" | "CONTAIN" | "DEFER" | "DENY" => Some(verdict::parse(s)),
        _ => None,
    }
}

fn string_list(v: &Json) -> Option<Vec<String>> {
    let items = v.as_array()?;
    let mut out = Vec::new();
    for item in items {
        out.push(item.as_string()?);
    }
    Some(out)
}

pub fn handle(input: &Json) -> Output {
    match text(input, "op").as_deref() {
        Some("execute") => {}
        Some(_) => return Output::Error("unknown_op".into()),
        None => return invalid(),
    }
    if input.keys().iter().any(|k| !KEYS.contains(&k.as_str())) {
        return invalid();
    }
    let (Some(decision), Some(action), Some(token_id)) = (
        text(input, "decision"),
        text(input, "action"),
        text(input, "token_id"),
    ) else {
        return invalid();
    };
    let Some(now) = input.get("now_unix_ms").and_then(i64_value) else {
        return invalid();
    };
    let authority = match input.get("authority") {
        None => Verdict::Allow,
        Some(v) => {
            let Some(word) = v.as_string() else {
                return invalid();
            };
            let Some(verdict) = verdict_word(&word) else {
                return invalid();
            };
            verdict
        }
    };
    let evaluators = match input.get("evaluators") {
        None => Vec::new(),
        Some(v) => {
            let Some(words) = string_list(v) else {
                return invalid();
            };
            let mut out = Vec::new();
            for word in words {
                let Some(verdict) = verdict_word(&word) else {
                    return invalid();
                };
                out.push(verdict);
            }
            out
        }
    };
    let key_mode = match text(input, "key").as_deref() {
        None | Some("trusted") => KeyMode::Trusted,
        Some("unavailable") => KeyMode::Unavailable,
        Some("unknown") => KeyMode::Unknown,
        Some("conformance_test") => KeyMode::ConformanceTest,
        Some("other") => KeyMode::Other,
        Some(_) => return invalid(),
    };
    let revoked = match input.get("revoked") {
        None => Vec::new(),
        Some(v) => {
            let Some(ids) = string_list(v) else {
                return invalid();
            };
            ids
        }
    };
    let min_epoch = match input.get("min_epoch") {
        None => 0,
        Some(v) => {
            let Some(n) = u64_value(v) else {
                return invalid();
            };
            n
        }
    };
    let (fail_rev, fail_epoch) = match text(input, "revocation").as_deref() {
        None | Some("ok") => (false, false),
        Some("unavailable") => (true, false),
        Some("epoch_unavailable") => (false, true),
        Some(_) => return invalid(),
    };
    let spent_mode = match text(input, "spent").as_deref() {
        None | Some("first") => SpentMode::First,
        Some("already") => SpentMode::Already,
        Some("unavailable") => SpentMode::Unavailable,
        Some("invalid") => SpentMode::Invalid,
        Some(_) => return invalid(),
    };
    let audit_fail = match text(input, "audit").as_deref() {
        None | Some("ok") => false,
        Some("fail") => true,
        Some(_) => return invalid(),
    };
    let effect = match text(input, "effect").as_deref() {
        None | Some("ok") => EffectKind::Ok,
        Some("error") => EffectKind::Error,
        Some("panic") => EffectKind::Panic,
        Some(_) => return invalid(),
    };
    let prior = match input.get("prior_now_unix_ms") {
        None => None,
        Some(v) => {
            let Some(n) = i64_value(v) else {
                return invalid();
            };
            Some(n)
        }
    };
    let signature = match input.get("signature") {
        None => match canonicalize(decision.as_bytes()) {
            Ok(jcs) => fixed_signing().sign(Domain::Decision, &jcs).to_hex(),
            Err(_) => "a".repeat(128),
        },
        Some(v) => {
            let Some(sig) = v.as_string() else {
                return invalid();
            };
            sig
        }
    };
    let Ok(test_key) = conformance_public() else {
        return invalid();
    };
    let keys = Keys {
        mode: key_mode,
        trusted: fixed_signing().verifying_key().to_bytes(),
        other: SigningKey::from_bytes(&OTHER_SEED)
            .verifying_key()
            .to_bytes(),
        test: test_key,
        kid: fixed_kid(),
    };
    let rev = Rev {
        fail: fail_rev,
        fail_epoch,
        revoked,
        min_epoch,
    };
    let spent = Spent { mode: spent_mode };
    let audit = Audit { fail: audit_fail };
    let pep = Pep::new(&keys, &rev, &spent, &audit);
    if let Some(prior_now) = prior {
        let warm_sig = "a".repeat(128);
        let warm = Request {
            decision: b"[]",
            signature: &warm_sig,
            action: b"{}",
            token_id: "warm",
            now_unix_ms: prior_now,
            authority: Verdict::Deny,
            evaluators: &[],
        };
        // Refused (DENY, bogus decision); only the high-water mark moves.
        match pep.execute(&warm, |_| Ok::<(), ()>(())) {
            Ok(_) | Err(_) => {}
        }
    }
    let req = Request {
        decision: decision.as_bytes(),
        signature: &signature,
        action: action.as_bytes(),
        token_id: &token_id,
        now_unix_ms: now,
        authority,
        evaluators: &evaluators,
    };
    match pep.execute(&req, |permit| -> Result<Ran, Ran> {
        if matches!(effect, EffectKind::Panic) {
            return stimulus_panic();
        }
        let payload = match to_jcs(permit.payload()) {
            Ok(bytes) => String::from_utf8(bytes).unwrap_or_default(),
            Err(_) => String::new(),
        };
        let ran = Ran {
            tool: permit.tool().to_owned(),
            verdict: permit.verdict().as_str(),
            payload,
        };
        match effect {
            EffectKind::Error => Err(ran),
            EffectKind::Ok | EffectKind::Panic => Ok(ran),
        }
    }) {
        Ok(executed) => {
            let (effect_name, ran) = match executed.result {
                Ok(ran) => ("ok", ran),
                Err(ran) => ("error", ran),
            };
            Output::Ok(Json::obj([
                ("effect", Json::str(effect_name)),
                ("outcome_audit", Json::Bool(executed.outcome.is_ok())),
                ("payload", Json::str(&ran.payload)),
                ("tool", Json::str(&ran.tool)),
                ("verdict", Json::str(ran.verdict)),
            ]))
        }
        Err(refusal) => Output::Error(refusal.code.as_str().into()),
    }
}

#[cfg(test)]
#[path = "executor_table.rs"]
mod table;
