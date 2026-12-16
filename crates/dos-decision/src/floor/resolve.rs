//! Who may resolve a DEFER (E38, J7-07). A DEFER names the affected owners (the parties)
//! and the arbiters each party appointed before the case opened. It resolves to ALLOW only
//! when every party's side approves, each side by the party itself or by an arbiter that
//! party appointed in advance. Consequences:
//!
//! * a party to the conflict alone never resolves it (every other side must approve too);
//! * the operator is never an arbiter and has no default say; an operator approval counts
//!   only for the operator's own side when the operator is itself a party;
//! * an arbiter who is also a party, or appointed after the case opened, does not count;
//! * a case with an unknown party (or with no typed effect) never resolves to ALLOW: only a
//!   new evaluation with new evidence can change it;
//! * any counted side may reject, which resolves to DENY (refusing is always safe);
//! * time never resolves a case to ALLOW: [`DeferCase::on_timeout`] is DENY;
//! * an arbiter appointed by several parties counts for the first appointment only;
//! * a resolution to ALLOW does not run the effect: the floor re-runs every row with the
//!   resolved parties (`Floor::decide_resolved`), so a later row can still DEFER or refuse.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use dos_core::verdict::Verdict;

/// A party's advance appointment of an arbiter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Appointment {
    pub party: String,
    pub arbiter: String,
    pub at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vote {
    Approve,
    Reject,
}

/// One authenticated vote (authentication is the caller's: the `by` id is the verified
/// signer of the vote, never a claimed name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub by: String,
    pub vote: Vote,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Every side approved: the floor no longer objects (the core decision still applies).
    Allow,
    /// A counted side rejected.
    Deny,
    /// Not resolved (yet, or ever for an unresolvable case).
    Pending,
}

impl Resolution {
    /// The floor verdict after this resolution. Only `Allow` permits.
    pub fn verdict(self) -> Verdict {
        match self {
            Resolution::Allow => Verdict::Allow,
            Resolution::Deny => Verdict::Deny,
            Resolution::Pending => Verdict::Defer,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferCase {
    pub opened_ms: i64,
    /// Identified affected owners, the principal included.
    pub parties: BTreeSet<String>,
    /// Per party: the arbiters it appointed before `opened_ms` (operator and parties removed).
    pub arbiters: BTreeMap<String, BTreeSet<String>>,
    /// An unknown or unidentified party is affected, or the effect is untyped.
    pub unresolvable: bool,
    pub operator: String,
    /// The action this case is about (set by the floor); a resolution applies to it only.
    pub action_fp: String,
}

impl DeferCase {
    /// Open a case. Appointments made at or after `opened_ms`, by someone who is not a
    /// party, naming the operator, or naming a party are dropped.
    pub fn open(
        opened_ms: i64,
        parties: BTreeSet<String>,
        unresolvable: bool,
        operator: &str,
        appointments: &[Appointment],
    ) -> DeferCase {
        let mut valid: Vec<&Appointment> = appointments
            .iter()
            .filter(|a| {
                a.at_ms < opened_ms
                    && parties.contains(&a.party)
                    && a.arbiter != operator
                    && !parties.contains(&a.arbiter)
                    && !a.arbiter.is_empty()
            })
            .collect();
        // An arbiter appointed by several sides speaks for one side only: the first by
        // appointment time, ties broken by party id (E38, owner question).
        valid.sort_by(|x, y| (x.at_ms, &x.party).cmp(&(y.at_ms, &y.party)));
        let mut taken: BTreeSet<&str> = BTreeSet::new();
        let mut arbiters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for a in valid {
            if taken.insert(a.arbiter.as_str()) {
                arbiters
                    .entry(a.party.clone())
                    .or_default()
                    .insert(a.arbiter.clone());
            }
        }
        DeferCase {
            opened_ms,
            parties,
            arbiters,
            unresolvable,
            operator: operator.into(),
            action_fp: String::new(),
        }
    }

    /// Everyone whose vote counts for some side: the parties and their arbiters.
    pub fn resolvers(&self) -> BTreeSet<String> {
        let mut r = self.parties.clone();
        for a in self.arbiters.values() {
            r.extend(a.iter().cloned());
        }
        r
    }

    /// Does `by` speak for `side`?
    fn speaks_for(&self, by: &str, side: &str) -> bool {
        if by == side {
            return true; // a party speaks for itself, the operator too if it is a party
        }
        by != self.operator && self.arbiters.get(side).is_some_and(|a| a.contains(by))
    }

    pub fn resolve(&self, votes: &[Approval]) -> Resolution {
        let counted = |v: &Approval| self.parties.iter().any(|p| self.speaks_for(&v.by, p));
        if votes.iter().any(|v| v.vote == Vote::Reject && counted(v)) {
            return Resolution::Deny;
        }
        if self.unresolvable || self.parties.len() < 2 {
            return Resolution::Pending;
        }
        let every_side = self.parties.iter().all(|p| {
            votes
                .iter()
                .any(|v| v.vote == Vote::Approve && self.speaks_for(&v.by, p))
        });
        if every_side {
            Resolution::Allow
        } else {
            Resolution::Pending
        }
    }

    /// A case that is not resolved in time is refused. Never ALLOW.
    pub fn on_timeout(&self) -> Verdict {
        Verdict::Deny
    }
}
