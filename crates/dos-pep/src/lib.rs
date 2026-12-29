//! Decision OS policy enforcement point.
//!
//! `Pep::execute` runs an effect only when a decision signed by a trusted key is bound
//! to the exact action, permits it (also after the live authority and evaluator
//! verdicts are met in), is unexpired and unrevoked, and its one-time token is spent
//! now for the first time, with an audit entry durable before anything runs.
//! Every call writes an entry; every error is a refusal (fail closed).
//!
//! No I/O and no clock of its own: stores are traits, time is `Request::now_unix_ms`,
//! raised to the spent store's durable high-water mark (design/pep-durable-clock.md), so
//! a restart with an earlier clock cannot undo a time already accepted (RT-4).
//! Spec: `design/pep.md`, `spec/MODEL.md`, `spec/sign.md`, `spec/verdict.md`.
#![forbid(unsafe_code)]

mod audit;
mod check;
mod code;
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
    /// Highest `now` seen by this instance. Time never goes backwards for this PEP
    /// (U-EXPIRY); across restarts the spent store's durable mark carries it.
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

    /// The time every check uses: `max(request now, this instance's mark, the store's
    /// durable mark)`. A rolled-back `now` is clamped up, never trusted (design/
    /// pep-durable-clock.md, choice (b)). A `now` past the store's ceiling (wall + 5
    /// min) is refused as `bad_time` before it can raise this instance's mark (RV42-1);
    /// an unreadable mark or ceiling refuses as `spent_store_unavailable`. Only the
    /// store's (wall-clamped) mark is carried to later calls, never the raw request `now`.
    fn clock(&self, now: i64) -> Result<i64, Code> {
        if !check::in_range(now) {
            return Ok(now); // refused as bad_time; must not poison the high-water mark
        }
        let unavailable = |_| Code::SpentStoreUnavailable;
        if let Some(ceiling) = self.spent.time_ceiling().map_err(unavailable)?
            && now > ceiling
        {
            return Err(Code::BadTime);
        }
        // E-A8: a store that trusts the host clock gives a floor; a lower `now` is raised.
        let floor = self.spent.time_floor().map_err(unavailable)?;
        let now = now.max(floor.unwrap_or(i64::MIN));
        // The time is made durable before any check uses it, so even a call refused
        // before the spend moves the mark, and a restart cannot go back (F1 round 6).
        // This runs before the signature check, so `now` is unauthenticated: a durable
        // store persists it only up to the host wall clock, and this instance's mark
        // carries only what the store returned. The request's own (possibly later) `now`
        // applies to this call alone, so a forged request cannot push the time ahead for
        // honest callers, in this process or after a restart (RV46 suspicion).
        let durable = self.spent.raise_high_water(now).map_err(unavailable)?;
        let mark = self
            .high_water
            .fetch_max(durable, Ordering::SeqCst)
            .max(durable);
        Ok(now.max(mark))
    }

    fn refuse(&self, code: Code, now: i64, d: &Digests) -> Refusal {
        let audit = if code == Code::AuditUnavailable {
            Err(StoreError::Unavailable) // the sink just failed; do not pretend otherwise
        } else {
            audit::refused(self.audit, code, now, d)
        };
        Refusal { code, audit }
    }

    /// Runs a call made with no policy context (no hints). A decision that signed a
    /// `context_digest` is refused here (`context_mismatch`).
    pub fn execute<T, E, F>(&self, req: &Request<'_>, effect: F) -> Result<Executed<T, E>, Refusal>
    where
        F: FnOnce(Permit<'_>) -> Result<T, E>,
    {
        self.execute_in_context::<T, E, F, &str>(req, &[], effect)
    }

    /// As [`Pep::execute`] for a call made with `hints`: the decision's signed
    /// `context_digest` must be `dos_core::fingerprint::context_digest(hints)` (absent for no
    /// hints), so a decision cannot be replayed under hints it was not decided under.
    pub fn execute_in_context<T, E, F, H>(
        &self,
        req: &Request<'_>,
        hints: &[H],
        effect: F,
    ) -> Result<Executed<T, E>, Refusal>
    where
        F: FnOnce(Permit<'_>) -> Result<T, E>,
        H: AsRef<str>,
    {
        let digests = Digests::of(req.decision, req.action, req.token_id);
        let now = self
            .clock(req.now_unix_ms)
            .map_err(|code| self.refuse(code, req.now_unix_ms, &digests))?;
        // The revocation epoch before row 21 reads anything (see the re-check below).
        let epoch_before = self
            .revocations
            .revocation_epoch()
            .map_err(|_| self.refuse(Code::RevocationUnavailable, now, &digests))?;
        let ctx = dos_core::fingerprint::context_digest(hints)
            .map_err(|_| self.refuse(Code::ContextMismatch, now, &digests))?;
        let checked = check::run(self.keys, self.revocations, req, now, ctx.as_deref())
            .map_err(|code| self.refuse(code, now, &digests))?;
        let intent = audit::intent(self.audit, &checked, now, &digests)
            .map_err(|_| self.refuse(Code::AuditUnavailable, now, &digests))?;
        // The spend and the durable mark move together: a purge that ran since the clock
        // was read has raised the mark above the expiry it deleted, so this refuses.
        let spent = self
            .spent
            .try_spend_at(req.token_id, checked.expires_at, now);
        if let Ok(at) = &spent {
            self.high_water.fetch_max(at.high_water, Ordering::SeqCst);
        }
        // Another process may have raised the mark since `clock`: every check is re-run
        // at the returned mark, so a key, capability or revocation that lapsed in between
        // refuses (the token is spent either way; refusing keeps it fail closed).
        let recheck = match &spent {
            Ok(at)
                if at.spend == Spend::First
                    && at.high_water > now
                    && at.high_water < checked.expires_at =>
            {
                check::run(
                    self.keys,
                    self.revocations,
                    req,
                    at.high_water,
                    ctx.as_deref(),
                )
                .err()
            }
            _ => None,
        };
        // The time the post-spend revocation re-check uses: the durable mark the spend
        // returned when it is above `now` (#42), so that re-check never asks at an older
        // time than the raised-mark re-check above did.
        let after_spend = match &spent {
            Ok(at) => at.high_water.max(now),
            Err(_) => now,
        };
        let refused = match (spent, recheck) {
            (Ok(at), _) if at.high_water >= checked.expires_at => Some(Code::Expired),
            (Ok(_), Some(code)) => Some(code),
            (Ok(at), None) if at.spend == Spend::First => None,
            (Ok(_), None) => Some(Code::AlreadySpent),
            (Err(StoreError::InvalidInput), _) => Some(Code::BadTokenId),
            (Err(StoreError::Unavailable), _) => Some(Code::SpentStoreUnavailable),
        };
        if let Some(code) = refused {
            let audit =
                audit::outcome(self.audit, &intent.entry_hash, false, "not_run", Some(code));
            return Err(Refusal { code, audit });
        }
        // Revocation beats a minted but unspent token (E41, J3-05). If any record was
        // appended since `epoch_before` (which was read before row 21), ask again now,
        // after the spend and before the effect. A revocation committed before this read
        // is seen either by row 21 or here; one committed after it is after the release.
        // The token stays spent: a revoked decision never runs.
        let recheck = match self.revocations.revocation_epoch() {
            Ok(e) if e == epoch_before => Ok(()),
            Ok(_) => checked.live.check(self.revocations, after_spend),
            Err(_) => Err(Code::RevocationUnavailable),
        };
        if let Err(code) = recheck {
            let audit =
                audit::outcome(self.audit, &intent.entry_hash, false, "not_run", Some(code));
            return Err(Refusal { code, audit });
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
