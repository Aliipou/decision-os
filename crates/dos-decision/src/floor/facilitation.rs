//! Facilitation chains (J7-25): a sequence of individually allowed effects that, inside one
//! window, composes to a violation of a third party. Compositions come from the signed effect
//! table (never from a model). The ledger records every effect the floor allowed; when the
//! current call completes a composition, the floor DEFERs it to the people the chain affects.
//!
//! Keys (`spec/floor.md` section 6):
//! * `bind = session`: steps in the same session;
//! * `bind = subject`: steps that affected the same identified person, in any session and by
//!   any principal (splitting a chain across session ids does not evade it).
//!
//! Bounded and fail closed: every entry belongs to the principal whose call made it, and each
//! principal holds at most [`MAX_ENTRIES`] live entries (one caller cannot fill the ledger for
//! everyone). Entries leave when they are older than the widest window, measured on their own
//! principal's clock; the whole ledger is swept before every check. A tagged call whose
//! principal is at the cap DEFERs (`ledger_full`) instead of evicting history an attacker could
//! have padded on purpose. Untagged calls are never steps, are not recorded and are never
//! refused for a full ledger.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use super::table::{Bind, Composition};

/// Live entries per principal.
pub const MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    session: String,
    tags: BTreeSet<String>,
    /// Identified affected persons other than the principal.
    subjects: BTreeSet<String>,
    /// On the principal's own (never decreasing) clock.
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

/// One call as the ledger sees it.
pub struct Step<'a> {
    pub principal: &'a str,
    pub session: &'a str,
    pub tags: &'a BTreeSet<String>,
    pub subjects: &'a BTreeSet<String>,
    /// The principal's clock for this call.
    pub now: i64,
}

#[derive(Default, Debug)]
pub struct Ledger {
    next: u64,
    entries: BTreeMap<u64, Entry>,
    /// Ids per principal in insertion order (times never decrease within a principal).
    by_principal: BTreeMap<String, VecDeque<u64>>,
    by_session: BTreeMap<String, BTreeSet<u64>>,
    by_subject: BTreeMap<String, BTreeSet<u64>>,
    /// Latest clock seen per principal (for the sweep).
    clocks: BTreeMap<String, i64>,
}

fn widest(cs: &[Composition]) -> i64 {
    cs.iter().map(|c| c.window_ms).max().unwrap_or(0)
}

/// Earliest-first in-order match of `steps` among `entries` (subsequence test).
fn match_steps<'e>(steps: &[String], entries: &[&'e Entry]) -> Option<Vec<&'e Entry>> {
    let mut out = Vec::with_capacity(steps.len());
    let mut it = entries.iter();
    for s in steps {
        let e = it.by_ref().find(|e| e.tags.contains(s))?;
        out.push(*e);
    }
    Some(out)
}

fn unindex(map: &mut BTreeMap<String, BTreeSet<u64>>, key: &str, id: u64) {
    if let Some(set) = map.get_mut(key) {
        set.remove(&id);
        if set.is_empty() {
            map.remove(key);
        }
    }
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop `principal`'s entries at or before `now - w`.
    fn prune_principal(&mut self, principal: &str, now: i64, w: i64) {
        let cut = now.saturating_sub(w);
        let Some(q) = self.by_principal.get_mut(principal) else {
            return;
        };
        let mut dead = Vec::new();
        while let Some(id) = q.front().copied() {
            match self.entries.get(&id) {
                Some(e) if e.at_ms > cut => break,
                _ => {
                    q.pop_front();
                    dead.push(id);
                }
            }
        }
        if q.is_empty() {
            self.by_principal.remove(principal);
        }
        for id in dead {
            if let Some(e) = self.entries.remove(&id) {
                unindex(&mut self.by_session, &e.session, id);
                for s in &e.subjects {
                    unindex(&mut self.by_subject, s, id);
                }
            }
        }
    }

    /// Sweep every principal against its own latest clock.
    fn sweep(&mut self, w: i64) {
        let clocks: Vec<(String, i64)> = self.clocks.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (p, now) in clocks {
            self.prune_principal(&p, now, w);
            if !self.by_principal.contains_key(&p) {
                self.clocks.remove(&p);
            }
        }
    }

    fn live(&self, ids: Option<&BTreeSet<u64>>, lo: i64) -> Vec<&Entry> {
        ids.into_iter()
            .flatten()
            .filter_map(|id| self.entries.get(id))
            // An entry from another principal may carry a later clock: kept (conservative).
            .filter(|e| e.at_ms > lo)
            .collect()
    }

    /// Does `step` complete a composition? Changes nothing but expired entries.
    pub fn check(&mut self, step: &Step<'_>, cs: &[Composition]) -> Chain {
        let w = widest(cs);
        let clock = self.clocks.entry(step.principal.into()).or_insert(step.now);
        *clock = (*clock).max(step.now);
        self.sweep(w);
        for c in cs {
            let Some((last, before)) = c.steps.split_last() else {
                continue;
            };
            if !step.tags.contains(last) {
                continue;
            }
            let lo = step.now.saturating_sub(c.window_ms);
            match c.bind {
                Bind::Subject => {
                    for s in step.subjects {
                        let mine = self.live(self.by_subject.get(s), lo);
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
                    let recent = self.live(self.by_session.get(step.session), lo);
                    if let Some(m) = match_steps(before, &recent) {
                        let mut parties: BTreeSet<String> = step.subjects.clone();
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
        let held = self
            .by_principal
            .get(step.principal)
            .map_or(0, VecDeque::len);
        if !step.tags.is_empty() && held >= MAX_ENTRIES {
            Chain::LedgerFull
        } else {
            Chain::None
        }
    }

    /// Record an effect the floor allowed. `check` must have returned `None` first.
    pub fn record(&mut self, step: &Step<'_>) {
        if step.tags.is_empty() {
            return; // an untagged effect can never be a step
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        let prev = self
            .by_principal
            .get(step.principal)
            .and_then(|q| q.back())
            .and_then(|last| self.entries.get(last))
            .map(|e| e.at_ms);
        let at_ms = prev.map_or(step.now, |p| p.max(step.now));
        self.by_principal
            .entry(step.principal.into())
            .or_default()
            .push_back(id);
        let clock = self.clocks.entry(step.principal.into()).or_insert(at_ms);
        *clock = (*clock).max(at_ms);
        self.by_session
            .entry(step.session.into())
            .or_default()
            .insert(id);
        for s in step.subjects {
            self.by_subject.entry(s.clone()).or_default().insert(id);
        }
        self.entries.insert(
            id,
            Entry {
                session: step.session.into(),
                tags: step.tags.clone(),
                subjects: step.subjects.clone(),
                at_ms,
            },
        );
    }

    /// Entries currently held for `session`.
    pub fn len(&self, session: &str) -> usize {
        self.by_session.get(session).map_or(0, BTreeSet::len)
    }

    /// Entries currently held in total.
    pub fn total(&self) -> usize {
        self.entries.len()
    }
}
