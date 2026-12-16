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

/// The one-time spend (Lean `trySpend`): `Ok` only when the store says this call spent
/// the token first; a replay, an invalid id and an unavailable store all refuse.
fn spend_once<S: SpentStore>(spent: &S, token_id: &str, expires_at: i64) -> Result<(), Code> {
    match spent.try_spend(token_id, expires_at) {
        Ok(Spend::First) => Ok(()),
        Ok(Spend::AlreadySpent) => Err(Code::AlreadySpent),
        Err(StoreError::InvalidInput) => Err(Code::BadTokenId),
        Err(StoreError::Unavailable) => Err(Code::SpentStoreUnavailable),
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
        if let Err(code) = spend_once(self.spent, req.token_id, checked.expires_at) {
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

/// Kani proofs of the one-time spend and the monotone clock. Run: `cargo kani -p dos-pep`.
#[cfg(kani)]
mod proofs {
    use super::*;
    use core::cell::{Cell, RefCell};

    /// Token ids the harness may present; `""` is outside the store contract.
    const IDS: [&str; 3] = ["a", "b", ""];

    /// An in-memory spent store with an atomic test-and-set (single-threaded here) and a
    /// switch that makes it unavailable.
    struct MemSpent {
        spent: RefCell<[bool; 2]>,
        down: Cell<bool>,
    }

    impl SpentStore for MemSpent {
        fn try_spend(&self, id: &str, _exp: i64) -> Result<Spend, StoreError> {
            if self.down.get() {
                return Err(StoreError::Unavailable);
            }
            let i = if id == "a" {
                0
            } else if id == "b" {
                1
            } else {
                return Err(StoreError::InvalidInput);
            };
            let mut s = self.spent.borrow_mut();
            let Some(slot) = s.get_mut(i) else {
                return Err(StoreError::InvalidInput);
            };
            if *slot {
                Ok(Spend::AlreadySpent)
            } else {
                *slot = true;
                Ok(Spend::First)
            }
        }
    }

    /// Over 4 calls with any ids and any store outages: each token lets the effect run at
    /// most once, never while the store is down, never for an invalid id; every other call
    /// is refused with the matching code.
    #[kani::proof]
    #[kani::unwind(5)]
    fn token_runs_at_most_once() {
        let store = MemSpent {
            spent: RefCell::new([false; 2]),
            down: Cell::new(false),
        };
        let mut runs = [0u8; 3];
        let mut replay_refused = false;
        let mut down_refused = false;
        for _ in 0..4 {
            let k: usize = kani::any();
            kani::assume(k < 3);
            let down: bool = kani::any();
            store.down.set(down);
            let Some(id) = IDS.get(k) else { return };
            let exp: i64 = kani::any();
            match spend_once(&store, id, exp) {
                Ok(()) => {
                    assert!(!down);
                    assert!(k < 2);
                    if let Some(r) = runs.get_mut(k) {
                        *r += 1;
                    }
                }
                Err(c) => {
                    if down {
                        assert!(c == Code::SpentStoreUnavailable);
                        down_refused = true;
                    } else if k == 2 {
                        assert!(c == Code::BadTokenId);
                    } else {
                        assert!(c == Code::AlreadySpent);
                        replay_refused = true;
                    }
                }
            }
        }
        assert!(runs.iter().all(|r| *r <= 1));
        assert!(runs.get(2) == Some(&0));
        kani::cover!(
            runs.get(0) == Some(&1) && runs.get(1) == Some(&1),
            "two different tokens both run"
        );
        kani::cover!(replay_refused, "a replay is refused");
        kani::cover!(
            down_refused && runs.get(0) == Some(&1),
            "a token runs after an outage"
        );
    }

    /// Stores that refuse everything; only the clock is exercised.
    struct Nop;
    impl KeyStore for Nop {
        fn verifying_key(&self, _: &str, _: i64) -> Result<Option<[u8; 32]>, StoreError> {
            Ok(None)
        }
    }
    impl RevocationSource for Nop {
        fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, StoreError> {
            Err(StoreError::Unavailable)
        }
        fn min_epoch(&self, _: &str) -> Result<u64, StoreError> {
            Err(StoreError::Unavailable)
        }
    }
    impl SpentStore for Nop {
        fn try_spend(&self, _: &str, _: i64) -> Result<Spend, StoreError> {
            Err(StoreError::Unavailable)
        }
    }
    impl AuditSink for Nop {
        fn append(&self, _: &[u8]) -> Result<AuditReceipt, StoreError> {
            Err(StoreError::Unavailable)
        }
    }

    /// U-EXPIRY: the PEP clock is the high-water mark of the in-range times seen; it never
    /// goes back, and an out-of-range time is returned as is (refused later as `bad_time`)
    /// without moving the mark.
    #[kani::proof]
    #[kani::unwind(4)]
    fn clock_never_goes_back() {
        let n = Nop;
        let pep = Pep::new(&n, &n, &n, &n);
        let times: [i64; 3] = kani::any();
        let mut high: Option<i64> = None;
        let mut last: Option<i64> = None;
        let mut held_back = false;
        for t in times {
            let c = pep.clock(t);
            if check::in_range(t) {
                let want = high.map_or(t, |h| h.max(t));
                assert!(c == want);
                assert!(c >= t);
                if let Some(l) = last {
                    assert!(c >= l);
                }
                held_back |= c > t;
                high = Some(want);
                last = Some(c);
            } else {
                assert!(c == t);
            }
        }
        kani::cover!(held_back, "a time behind the mark is lifted to it");
        kani::cover!(
            times.iter().any(|t| !check::in_range(*t)) && high.is_some(),
            "an out-of-range time does not poison the mark"
        );
    }
}
