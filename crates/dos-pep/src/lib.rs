//! Decision OS policy enforcement point.
//!
//! `Pep::execute` runs an effect only when a decision signed by a trusted key is bound
//! to the exact action, permits it (also after the live authority and evaluator
//! verdicts are met in), is unexpired and unrevoked, and its one-time token is spent
//! now for the first time, with an audit entry durable before anything runs.
//! Every call writes an entry; every error is a refusal (fail closed).
//!
//! No I/O and no clock read: stores are traits. Wall time is `Request::now_unix_ms`; the
//! caller also supplies a `MonotonicClock` that only bounds how far one call may move it
//! (`clock_jump`, see `clock.rs`). dos-pep compares numbers and never asks the host for time.
//! Spec: `design/pep.md`, `design/e13-pep.md`, `spec/MODEL.md`, `spec/sign.md`,
//! `spec/verdict.md`.
#![forbid(unsafe_code)]

mod audit;
mod check;
mod clock;
mod code;
mod value;

pub use audit::unknown_outcomes;
pub use clock::{
    DEFAULT_MAX_SKEW_MS, MAX_UNCONFIRMED_ELAPSED_MS, MIN_RESYNC_SPAN_MS, MonotonicClock,
    RESYNC_READINGS,
};
pub use code::{Class, Code};

use audit::Digests;
use dos_core::canon::Value;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use std::panic::{AssertUnwindSafe, catch_unwind};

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
    /// Highest accepted `now` and its monotonic anchor (U-EXPIRY): time never goes
    /// backwards for this PEP, and one call cannot move it more than the max skew ahead.
    clock: clock::Clock<'a>,
}

impl<'a, K: KeyStore, R: RevocationSource, S: SpentStore, A: AuditSink> Pep<'a, K, R, S, A> {
    pub fn new(
        keys: &'a K,
        revocations: &'a R,
        spent: &'a S,
        audit: &'a A,
        mono: &'a dyn MonotonicClock,
    ) -> Self {
        Pep {
            keys,
            revocations,
            spent,
            audit,
            clock: clock::Clock::new(mono, DEFAULT_MAX_SKEW_MS),
        }
    }

    /// Sets the max clock step (default 5 minutes; a negative skew is 0). The high-water
    /// mark and its anchor are kept, so calling this after `execute` cannot reset them
    /// (RT-E13-06).
    pub fn with_max_skew(mut self, max_skew_ms: i64) -> Self {
        self.clock.set_skew(max_skew_ms);
        self
    }

    /// The highest accepted `now`, if any verified call has set it.
    pub fn high_water(&self) -> Option<i64> {
        self.clock.high_water()
    }
    fn refuse(&self, code: Code, now: i64, d: &Digests) -> Refusal {
        self.refuse_entry(code, now, d, None)
    }

    fn refuse_entry(&self, code: Code, now: i64, d: &Digests, resync: Option<i64>) -> Refusal {
        let audit = if code == Code::AuditUnavailable {
            Err(StoreError::Unavailable) // the sink just failed; do not pretend otherwise
        } else {
            audit::refused(self.audit, code, now, d, resync)
        };
        Refusal { code, audit }
    }

    pub fn execute<T, E, F>(&self, req: &Request<'_>, effect: F) -> Result<Executed<T, E>, Refusal>
    where
        F: FnOnce(Permit<'_>) -> Result<T, E>,
    {
        let digests = Digests::of(req.decision, req.action, req.token_id);
        // The monotonic source is read first (a panic there is a refusal, RT-E13-05), but
        // the clock state moves only in `settle`, after the decision verified (check::run):
        // an unauthenticated request cannot touch the high-water mark (RT-E13-01/02).
        let Ok(reading) = self.clock.peek(req.now_unix_ms) else {
            return Err(self.refuse(Code::ClockUnavailable, req.now_unix_ms, &digests));
        };
        let provisional = reading.provisional;
        let mut resync: Option<i64> = None;
        let mut settled = provisional;
        let mut settle = |expires_at: Option<i64>| match self.clock.settle(&reading, expires_at) {
            clock::Settled::Accepted(t) => {
                settled = t;
                Ok(t)
            }
            clock::Settled::Jump => Err(Code::ClockJump),
            clock::Settled::Resync { from } => {
                resync = Some(from);
                Err(Code::ClockJump)
            }
        };
        let result = check::run(self.keys, self.revocations, req, provisional, &mut settle);
        let checked = match result {
            Ok(c) => c,
            // a refused jump is audited with the time that was presented
            Err(Code::ClockJump) => {
                let r = self.refuse_entry(Code::ClockJump, req.now_unix_ms, &digests, resync);
                // the resync takes effect only once its refused entry is durable
                if resync.is_some() && r.audit.is_ok() {
                    self.clock.commit_resync(&reading);
                }
                return Err(r);
            }
            Err(code) => return Err(self.refuse(code, settled, &digests)),
        };
        let now = checked.now;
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
