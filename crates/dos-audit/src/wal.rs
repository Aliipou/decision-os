//! The write-ahead rule, checked on a verified log (`design/audit-wal.md` section 1).
//!
//! The PEP (`dos_pep::Pep::execute`) appends an `intent` entry and gets its durable receipt
//! before it releases an effect, then appends an `outcome` entry naming the intent by its
//! `entry_hash`. On the log this means: every `outcome` names an `intent` that is earlier in
//! the chain, and no intent has two outcomes (an effect released twice). An intent with no
//! outcome is allowed: the process died between the write and the effect, or between the
//! effect and the outcome; its result is unknown and it is listed, never assumed.

use std::collections::HashMap;

use crate::record::LogEntry;

/// A log that breaks the write-ahead rule. Any of these makes the log unusable to clear
/// anyone (`judge`): an effect may have been released without its prior durable entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalViolation {
    /// An `outcome` whose `intent_hash` is not an earlier `intent` entry.
    OutcomeWithoutPriorIntent { seq: u64 },
    /// A second `outcome` for the same intent.
    DuplicateOutcome { seq: u64 },
    /// An `outcome` without a string `intent_hash` or a boolean `executed`.
    MalformedOutcome { seq: u64 },
}

/// What the write-ahead check found in a log that keeps the rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalReport {
    /// Number of `intent` entries.
    pub intents: usize,
    /// Outcomes with `executed: true` (effects that were released).
    pub executed: usize,
    /// Intents with no outcome, by `entry_hash`, in log order: unknown results.
    pub open_intents: Vec<String>,
}

/// Checks the write-ahead rule over the entries of a verified log, in log order.
pub fn check_write_ahead(entries: &[LogEntry]) -> Result<WalReport, WalViolation> {
    // intent entry_hash -> has an outcome
    let mut intents: HashMap<&str, bool> = HashMap::new();
    let mut order: Vec<&str> = Vec::new();
    let mut executed = 0usize;
    for e in entries {
        match e.kind() {
            Some("intent") => {
                intents.insert(e.entry_hash.as_str(), false);
                order.push(e.entry_hash.as_str());
            }
            Some("outcome") => {
                let (Some(target), Some(ran)) = (e.str("intent_hash"), e.bool("executed")) else {
                    return Err(WalViolation::MalformedOutcome { seq: e.seq });
                };
                match intents.get_mut(target) {
                    None => return Err(WalViolation::OutcomeWithoutPriorIntent { seq: e.seq }),
                    Some(done) if *done => {
                        return Err(WalViolation::DuplicateOutcome { seq: e.seq });
                    }
                    Some(done) => *done = true,
                }
                if ran {
                    executed += 1;
                }
            }
            _ => {}
        }
    }
    let open_intents = order
        .into_iter()
        .filter(|h| intents.get(h) == Some(&false))
        .map(str::to_owned)
        .collect();
    Ok(WalReport {
        intents: intents.len(),
        executed,
        open_intents,
    })
}
