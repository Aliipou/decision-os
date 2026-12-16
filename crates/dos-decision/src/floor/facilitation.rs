//! Facilitation chains (J7-25): a sequence of individually allowed effects that, inside one
//! session and time window, composes to a violation of a third party. Compositions come
//! from the signed effect table (never from a model). The ledger records every effect the
//! floor allowed; when the current call completes a composition, the floor DEFERs it to the
//! people the chain affects.
//!
//! Bounded and fail closed: a session holds at most [`MAX_ENTRIES`] entries and the ledger
//! at most [`MAX_SESSIONS`] sessions. Entries leave only when they are older than the widest
//! window; if a session or the ledger is full of entries still inside a window, nothing is
//! evicted and the call DEFERs (`ledger_full`) instead of forgetting history an attacker
//! could have padded on purpose.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use super::table::{Bind, Composition};

pub const MAX_ENTRIES: usize = 4096;
pub const MAX_SESSIONS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    tags: BTreeSet<String>,
    /// Identified affected persons other than the principal.
    subjects: BTreeSet<String>,
    at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chain {
    /// No composition completes.
    None,
    /// Composition `name` completes; `parties` are the third parties it affects.
    Completes {
        name: String,
        parties: BTreeSet<String>,
    },
    /// History could not be kept: refuse to guess.
    LedgerFull,
}

#[derive(Default, Debug)]
pub struct Ledger {
    sessions: BTreeMap<String, VecDeque<Entry>>,
}

fn widest(cs: &[Composition]) -> i64 {
    cs.iter().map(|c| c.window_ms).max().unwrap_or(0)
}

/// Earliest-first in-order match of `steps` among `entries` (subsequence test). Returns the
/// matched entries, or `None`.
fn match_steps<'e>(steps: &[String], entries: &[&'e Entry]) -> Option<Vec<&'e Entry>> {
    let mut out = Vec::with_capacity(steps.len());
    let mut it = entries.iter();
    for s in steps {
        let e = it.by_ref().find(|e| e.tags.contains(s))?;
        out.push(*e);
    }
    Some(out)
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, session: &str, now: i64, cs: &[Composition]) {
        let w = widest(cs);
        if let Some(q) = self.sessions.get_mut(session) {
            while q.front().is_some_and(|e| e.at_ms <= now.saturating_sub(w)) {
                q.pop_front();
            }
            if q.is_empty() {
                self.sessions.remove(session);
            }
        }
    }

    /// Does the call with `tags` affecting `subjects` complete a composition?
    pub fn check(
        &mut self,
        session: &str,
        tags: &BTreeSet<String>,
        subjects: &BTreeSet<String>,
        now: i64,
        cs: &[Composition],
    ) -> Chain {
        self.prune(session, now, cs);
        let empty = VecDeque::new();
        let q = self.sessions.get(session).unwrap_or(&empty);
        for c in cs {
            let Some((last, before)) = c.steps.split_last() else {
                continue;
            };
            if !tags.contains(last) {
                continue;
            }
            let lo = now.saturating_sub(c.window_ms);
            let recent: Vec<&Entry> = q
                .iter()
                .filter(|e| e.at_ms > lo && e.at_ms <= now)
                .collect();
            match c.bind {
                Bind::Subject => {
                    for s in subjects {
                        let mine: Vec<&Entry> = recent
                            .iter()
                            .copied()
                            .filter(|e| e.subjects.contains(s))
                            .collect();
                        if match_steps(before, &mine).is_some() {
                            let mut parties = BTreeSet::new();
                            parties.insert(s.clone());
                            return Chain::Completes {
                                name: c.name.clone(),
                                parties,
                            };
                        }
                    }
                }
                Bind::Session => {
                    if let Some(m) = match_steps(before, &recent) {
                        let mut parties: BTreeSet<String> = subjects.clone();
                        for e in m {
                            parties.extend(e.subjects.iter().cloned());
                        }
                        return Chain::Completes {
                            name: c.name.clone(),
                            parties,
                        };
                    }
                }
            }
        }
        let full = q.len() >= MAX_ENTRIES
            || (!self.sessions.contains_key(session) && self.sessions.len() >= MAX_SESSIONS);
        if full { Chain::LedgerFull } else { Chain::None }
    }

    /// Record an effect the floor allowed. Never backdates: the entry's time is at least the
    /// session's latest. `check` must have returned `None` first (capacity is checked there).
    pub fn record(
        &mut self,
        session: &str,
        tags: &BTreeSet<String>,
        subjects: &BTreeSet<String>,
        now: i64,
    ) {
        if tags.is_empty() {
            return; // an untagged effect can never be a step
        }
        let q = self.sessions.entry(session.into()).or_default();
        let at_ms = q.back().map_or(now, |e| e.at_ms.max(now));
        q.push_back(Entry {
            tags: tags.clone(),
            subjects: subjects.clone(),
            at_ms,
        });
    }

    /// Entries currently held for `session`.
    pub fn len(&self, session: &str) -> usize {
        self.sessions.get(session).map_or(0, VecDeque::len)
    }
}
