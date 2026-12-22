//! Decision OS policy enforcement point.
//!
//! `Pep::execute` runs an effect only when a decision signed by a trusted key is bound
//! to the exact action, permits it (also after the live authority and evaluator
//! verdicts are met in), is unexpired and unrevoked, and its one-time token is spent
//! now for the first time, with an audit entry durable before anything runs.
//! Every call writes an entry; every error is a refusal (fail closed).
//!
//! No I/O and no clock of its own: stores are traits, time is `Request::now_unix_ms`.
//! Spec: `design/pep.md`, `spec/MODEL.md`, `spec/sign.md`, `spec/verdict.md`.
#![forbid(unsafe_code)]
// Verus only (`cfg(verus_keep_ghost)` is set by the Verus driver, never by cargo): the gate's specs.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

mod audit;
mod check;
mod code;
mod gate;
mod value;

pub use audit::unknown_outcomes;
pub use code::{Class, Code};

use audit::Digests;
use dos_core::canon::Value;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicI64, Ordering};

/// One call. `authority` and `evaluators` are the live verdicts at execution time; they
/// are met with the signed verdict, so they can only lower it. `authority` has no
/// default: a caller must say what the authority answered (DENY if it did not).
pub struct Request<'a> {
    pub decision: &'a [u8],
    pub signature: &'a str,
    pub action: &'a [u8],
    pub token_id: &'a str,
    pub now_unix_ms: i64,
    pub authority: Verdict,
    pub evaluators: &'a [Verdict],
}

/// A refused call. `audit` is the receipt of the entry that recorded the refusal, or
/// the store error if it could not be written (the call is refused either way).
#[derive(Debug)]
pub struct Refusal {
    pub code: Code,
    pub audit: Result<AuditReceipt, StoreError>,
}

impl Refusal {
    pub fn class(&self) -> Class {
        self.code.class()
    }
}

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

/// The effect ran (or was entered). `outcome` is the receipt of the closing audit entry;
/// if it is an error the effect still happened and `unknown_outcomes` will list it.
#[derive(Debug)]
pub struct Executed<T, E> {
    pub result: Result<T, E>,
    pub intent: AuditReceipt,
    pub outcome: Result<AuditReceipt, StoreError>,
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
        gate::clock_max(self.high_water.fetch_max(now, Ordering::SeqCst), now)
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
        let checked =
            check::run(self.keys, req, now).map_err(|code| self.refuse(code, now, &digests))?;
        let mut ports = Live {
            revocations: self.revocations,
            spent: self.spent,
            audit: self.audit,
            checked: &checked,
            digests: &digests,
            token_id: req.token_id,
            now,
            intent: None,
        };
        let decided = gate::admit(
            &mut ports,
            &checked.facts,
            req.authority,
            req.evaluators,
            now,
        );
        let (verdict, intent) = match (decided, ports.intent) {
            (Ok(v), Some(intent)) => (v, intent),
            (Err(code), Some(intent)) => {
                // after the intent entry: close it (row 25 refusals)
                let audit =
                    audit::outcome(self.audit, &intent.entry_hash, false, "not_run", Some(code));
                return Err(Refusal { code, audit });
            }
            (Err(code), None) => return Err(self.refuse(code, now, &digests)),
            // unreachable (`admit` grants only after a durable intent); refuse anyway
            (Ok(_), None) => return Err(self.refuse(Code::AuditUnavailable, now, &digests)),
        };
        let permit = Permit {
            tool: &checked.tool,
            payload: &checked.payload,
            token_id: req.token_id,
            verdict,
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

/// The gate's I/O (rows 21, 24, 25), forwarded to the trusted stores. It decides nothing:
/// every answer goes back to `gate::admit`, which owns the order and the refusals.
struct Live<'a, R, S, A> {
    revocations: &'a R,
    spent: &'a S,
    audit: &'a A,
    checked: &'a check::Checked,
    digests: &'a Digests,
    token_id: &'a str,
    now: i64,
    /// The receipt of the intent entry, once written.
    intent: Option<AuditReceipt>,
}

impl<R: RevocationSource, S: SpentStore, A: AuditSink> gate::Ports for Live<'_, R, S, A> {
    fn any_revoked(&mut self) -> Option<bool> {
        self.revocations
            .any_revoked(&self.checked.revocation_ids, self.now)
            .ok()
    }
    fn min_epoch(&mut self) -> Option<u64> {
        self.revocations.min_epoch(&self.checked.kid).ok()
    }
    fn intent(&mut self, verdict: Verdict) -> bool {
        match audit::intent(self.audit, self.checked, verdict, self.now, self.digests) {
            Ok(receipt) => {
                self.intent = Some(receipt);
                true
            }
            Err(_) => false,
        }
    }
    fn try_spend(&mut self, expires_at: i64) -> Result<Spend, StoreError> {
        self.spent.try_spend(self.token_id, expires_at)
    }
}
