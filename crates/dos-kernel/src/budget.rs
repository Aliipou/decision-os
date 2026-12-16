//! Aggregate caps: limits on the *sum* of what is minted across calls, sequences and
//! sessions, not only per call (workstream D, J6-05 "salami escalation").
//!
//! A [`CapRule`] covers every capability that starts with its prefix (so a cap on
//! `tool:bank/` sums every bank tool) and is keyed by the prefix, and optionally the actor.
//! It is never keyed by a session, a connection or a process: a new session, a reconnect or
//! a second agent of the same actor does not get a fresh budget. The measure is the number
//! of calls or an integer payload field (`amount`); a call whose measure cannot be read
//! (missing, negative, fractional, too large) is refused, never counted as zero.
//!
//! The ledger only ever lowers what is allowed: history can exhaust a budget, nothing in
//! it can raise one (J6-04: no authority from success history). Charges are made before
//! the decision is signed, so a call that is then refused elsewhere still counts
//! (over-counting is the safe direction). Rules are charged one after another; if a later
//! rule refuses, earlier charges stay (again over-counting).

use std::collections::BTreeMap;
use std::sync::Mutex;

use dos_core::canon::Value;
use dos_core::store::StoreError;

/// Largest integer a JSON number carries exactly (2^53 - 1).
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
/// Most charges remembered per key (bounds memory; beyond it the key is refused).
pub const MAX_EVENTS_PER_KEY: usize = 1 << 16;

/// What one call costs against a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Measure {
    /// Each call costs 1.
    Calls,
    /// The call costs the value of this top-level integer payload field.
    Amount(String),
}

/// Whose calls are summed. There is deliberately no per-session scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every actor and every session together.
    All,
    /// Per actor, across all of its sessions.
    Actor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapRule {
    pub capability_prefix: String,
    pub scope: Scope,
    pub measure: Measure,
    /// The most the window may sum to (inclusive).
    pub limit: u64,
    /// Sliding window length; the sum is over charges in `(now - window_ms, now]`.
    pub window_ms: i64,
}

/// Why a call was refused by the caps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapRefusal {
    /// The rule's sum would go over its limit.
    OverCap { rule: usize },
    /// The measure could not be read from the payload.
    MeasureMissing { rule: usize },
    /// The ledger could not answer (fail closed).
    LedgerUnavailable,
}

impl CapRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            CapRefusal::OverCap { .. } => "aggregate_cap",
            CapRefusal::MeasureMissing { .. } => "cap_measure_missing",
            CapRefusal::LedgerUnavailable => "cap_ledger_unavailable",
        }
    }
}

/// Atomic check-and-charge. `Ok(true)`: charged (the window sum plus `amount` is at most
/// `limit`). `Ok(false)`: not charged, over the limit. Must be atomic across every user of
/// the same ledger (threads, sessions, processes sharing it).
pub trait BudgetLedger {
    fn try_charge(
        &self,
        key: &str,
        amount: u64,
        limit: u64,
        since_exclusive_ms: i64,
        now_ms: i64,
    ) -> Result<bool, StoreError>;
}

/// In-memory ledger (one process). Times that go backwards are refused.
#[derive(Default)]
pub struct MemoryLedger {
    events: Mutex<BTreeMap<String, Vec<(i64, u64)>>>,
}

impl BudgetLedger for MemoryLedger {
    fn try_charge(
        &self,
        key: &str,
        amount: u64,
        limit: u64,
        since_exclusive_ms: i64,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let mut all = self.events.lock().map_err(|_| StoreError::Unavailable)?;
        let ev = all.entry(key.to_owned()).or_default();
        if ev.last().is_some_and(|(t, _)| *t > now_ms) {
            return Err(StoreError::InvalidInput);
        }
        ev.retain(|(t, _)| *t > since_exclusive_ms);
        let mut sum: u64 = 0;
        for (_, a) in ev.iter() {
            sum = sum.checked_add(*a).ok_or(StoreError::InvalidInput)?;
        }
        let Some(total) = sum.checked_add(amount) else {
            return Ok(false);
        };
        if total > limit {
            return Ok(false);
        }
        if ev.len() >= MAX_EVENTS_PER_KEY {
            return Err(StoreError::Unavailable);
        }
        ev.push((now_ms, amount));
        Ok(true)
    }
}

/// A set of rules over one ledger.
pub struct AggregateCaps<L> {
    rules: Vec<CapRule>,
    ledger: L,
}

/// Why a rule set was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapConfigError {
    EmptyPrefix,
    BadWindow,
    EmptyMeasureField,
}

fn amount_of(payload: &Value, field: &str) -> Option<u64> {
    let Value::Object(m) = payload else {
        return None;
    };
    let (_, Value::Number(n)) = m.iter().find(|(k, _)| k == field)? else {
        return None;
    };
    let f = n.get();
    if f < 0.0 || f.fract() != 0.0 || f > MAX_SAFE {
        return None;
    }
    Some(f as u64)
}

impl<L: BudgetLedger> AggregateCaps<L> {
    pub fn new(rules: Vec<CapRule>, ledger: L) -> Result<AggregateCaps<L>, CapConfigError> {
        for r in &rules {
            if r.capability_prefix.is_empty() {
                return Err(CapConfigError::EmptyPrefix);
            }
            if r.window_ms <= 0 {
                return Err(CapConfigError::BadWindow);
            }
            if matches!(&r.measure, Measure::Amount(f) if f.is_empty()) {
                return Err(CapConfigError::EmptyMeasureField);
            }
        }
        Ok(AggregateCaps { rules, ledger })
    }

    pub fn rules(&self) -> &[CapRule] {
        &self.rules
    }

    /// Charges every rule that covers `capability`. The inputs are the signed action's
    /// actor, capability and payload, and the charging party's own clock. There is no
    /// session parameter: a budget cannot be reset by opening a new session.
    pub fn charge(
        &self,
        actor: &str,
        capability: &str,
        payload: &Value,
        now_ms: i64,
    ) -> Result<(), CapRefusal> {
        for (i, r) in self.rules.iter().enumerate() {
            if !capability.starts_with(&r.capability_prefix) {
                continue;
            }
            let amount = match &r.measure {
                Measure::Calls => 1,
                Measure::Amount(f) => {
                    amount_of(payload, f).ok_or(CapRefusal::MeasureMissing { rule: i })?
                }
            };
            let key = match r.scope {
                Scope::All => format!("{i}|{}", r.capability_prefix),
                Scope::Actor => format!("{i}|{}|{actor}", r.capability_prefix),
            };
            let since = now_ms.saturating_sub(r.window_ms);
            match self.ledger.try_charge(&key, amount, r.limit, since, now_ms) {
                Ok(true) => {}
                Ok(false) => return Err(CapRefusal::OverCap { rule: i }),
                Err(_) => return Err(CapRefusal::LedgerUnavailable),
            }
        }
        Ok(())
    }
}
