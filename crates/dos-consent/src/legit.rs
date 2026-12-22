//! The legitimacy core of the consent gate: the order of the rules once every record of every
//! needed person has been checked. Formal Core v2 `decideN` (`formal/core-v2/CoreV2.lean`) with
//! the E-B7 order: an inalienable action or a signed waiver of an inalienable right is DENY and
//! absorbs everything after it (an unreadable source, a valid consent of someone else); then
//! stale sources; then the first needed person without a valid consent; else ALLOW.
//!
//! [`gate::decide`](crate::gate::decide) takes its verdict from [`gate_core`] and nothing else.
//!
//! Proved twice on THIS file (status/refine-fdk.md):
//! - Lean, on the Aeneas extraction of this module: `formal/fdk-aeneas/Refinement.lean` proves
//!   that `gate_core` returns (no panic, no divergence) exactly the outcome of the Lean spec
//!   `FdkSpec.gate`, and `FdkSpec.gate_bridge_*` link that spec to `CoreV2.decideN`.
//! - Verus, from the specs written next to the code below (attribute style). Every annotation
//!   is gated on `cfg(verus_keep_ghost)`, which only the Verus driver sets: a cargo build drops
//!   the attributes and the `verus!` block before type checking, so the shipped code is the
//!   plain Rust below. No new dependency.
//!
//! The code stays inside the subset Aeneas translates: enums, `match`, `if`, structural
//! recursion over owned lists (`Box`), no closures, no iterators, no traits, no arithmetic.

use alloc::boxed::Box;

use crate::error::Refusal;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
macro_rules! proof {
    ($($ghost:tt)*) => {};
}

/// What one record of a needed person is, once checked (`gate::check_record`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecClass {
    /// A valid consent (Lean `ValidV2`).
    Valid,
    /// A record of this person, signed by them, bound to this request, that touches an
    /// inalienable right (Lean `InalSigned`): DENY even though the person signed it.
    Inalienable,
    /// A source needed to judge the record could not be read or did not verify.
    Stale,
    /// Valid but for a duress disavowal that covers it (Lean `DisavowedReached`).
    Disavowed,
    /// Not a valid consent for any other reason.
    Other,
}

/// The checked records of one needed person, in store order.
#[cfg_attr(verus_keep_ghost, verus_verify)]
// No derives: Verus rejects derived impls on a recursive type (a cycle through `dyn Debug`).
pub enum Records {
    Nil,
    Cons(RecClass, Box<Records>),
}

/// One needed person: their records could not be listed, or the checked records.
#[cfg_attr(verus_keep_ghost, verus_verify)]
// No derives: Verus rejects derived impls on a recursive type (a cycle through `dyn Debug`).
pub enum PersonScan {
    Unreadable,
    Read(Records),
}

/// Every needed person, in the order of `gate::needed`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
// No derives: Verus rejects derived impls on a recursive type (a cycle through `dyn Debug`).
pub enum Persons {
    Nil,
    Cons(PersonScan, Box<Persons>),
}

/// The first readable needed person without a valid consent, if any.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Every readable needed person has a valid consent.
    No,
    /// That person has no valid record and no disavowed one.
    Missing,
    /// That person has no valid record, and a record that only a disavowal voids.
    Disavowed,
}

/// The gate's outcome. `Deny*` are DENY, `Defer*` are DEFER.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateOutcome {
    Allow,
    DenyMalformed,
    DeferNeedsUnknown,
    DenyInalienable,
    DeferStale,
    DeferMissing,
    DeferDisavowed,
}

/// The class of a record that `check_record` refused with `e`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r == RecClass::Inalienable) == (e == Refusal::InalienableRight),
        (r == RecClass::Stale) == (e == Refusal::SourcesStale),
        (r == RecClass::Disavowed) == (e == Refusal::ConsentDisavowed),
        r != RecClass::Valid,
))]
pub fn class_of(e: Refusal) -> RecClass {
    match e {
        Refusal::InalienableRight => RecClass::Inalienable,
        Refusal::SourcesStale => RecClass::Stale,
        Refusal::ConsentDisavowed => RecClass::Disavowed,
        _ => RecClass::Other,
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_has(*r, RecClass::Valid),
    decreases r,
))]
fn has_valid(r: &Records) -> bool {
    match r {
        Records::Nil => false,
        Records::Cons(c, tl) => match c {
            RecClass::Valid => true,
            _ => has_valid(tl),
        },
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_has(*r, RecClass::Inalienable),
    decreases r,
))]
fn has_inalienable(r: &Records) -> bool {
    match r {
        Records::Nil => false,
        Records::Cons(c, tl) => match c {
            RecClass::Inalienable => true,
            _ => has_inalienable(tl),
        },
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_has(*r, RecClass::Stale),
    decreases r,
))]
fn has_stale(r: &Records) -> bool {
    match r {
        Records::Nil => false,
        Records::Cons(c, tl) => match c {
            RecClass::Stale => true,
            _ => has_stale(tl),
        },
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_has(*r, RecClass::Disavowed),
    decreases r,
))]
fn has_disavowed(r: &Records) -> bool {
    match r {
        Records::Nil => false,
        Records::Cons(c, tl) => match c {
            RecClass::Disavowed => true,
            _ => has_disavowed(tl),
        },
    }
}

/// Some readable needed person has a signed waiver of an inalienable right (E-B7).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_any_inalienable(*ps),
    decreases ps,
))]
fn any_inalienable(ps: &Persons) -> bool {
    match ps {
        Persons::Nil => false,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => any_inalienable(tl),
            PersonScan::Read(rs) => {
                if has_inalienable(rs) {
                    true
                } else {
                    any_inalienable(tl)
                }
            }
        },
    }
}

/// Some needed person's records could not be listed, or some record could not be judged.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_any_stale(*ps),
    decreases ps,
))]
fn any_stale(ps: &Persons) -> bool {
    match ps {
        Persons::Nil => false,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => true,
            PersonScan::Read(rs) => {
                if has_stale(rs) {
                    true
                } else {
                    any_stale(tl)
                }
            }
        },
    }
}

/// The first readable needed person without a valid consent, and whether a disavowal is why.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(m =>
    ensures m == s_first_missing(*ps),
    decreases ps,
))]
fn first_missing(ps: &Persons) -> Missing {
    match ps {
        Persons::Nil => Missing::No,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => first_missing(tl),
            PersonScan::Read(rs) => {
                if has_valid(rs) {
                    first_missing(tl)
                } else if has_disavowed(rs) {
                    Missing::Disavowed
                } else {
                    Missing::Missing
                }
            }
        },
    }
}

/// The consent gate's verdict (Lean `decideC` / `decideN`, E-B7 order).
///
/// `malformed`: the action has no fingerprint. `needs_known`: the needs were attested.
/// `inalienable_action`: the action itself touches an inalienable right. `current`: the
/// consent sources answered fresh for the decision time. `persons`: the scan of every needed
/// person (empty when the gate stops before scanning).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(o =>
    ensures
        o == s_gate(malformed, needs_known, inalienable_action, current, *persons),
        // DENY absorbs (E2E-15) and a signed waiver is DENY (E-B7), whatever else holds.
        !malformed && needs_known && (inalienable_action || s_any_inalienable(*persons))
            ==> o == GateOutcome::DenyInalienable,
        // ALLOW only with positive support from every needed person, never by default.
        (o == GateOutcome::Allow) == (!malformed && needs_known && !inalienable_action
            && !s_any_inalienable(*persons) && current && !s_any_stale(*persons)
            && s_all_valid(*persons)),
        // Stale sources are DEFER unless a DENY applies first.
        !malformed && needs_known && !inalienable_action && !s_any_inalienable(*persons)
            && (!current || s_any_stale(*persons)) ==> o == GateOutcome::DeferStale,
))]
pub fn gate_core(
    malformed: bool,
    needs_known: bool,
    inalienable_action: bool,
    current: bool,
    persons: &Persons,
) -> GateOutcome {
    proof! {
        lemma_first_missing_no(*persons);
    }
    if malformed {
        return GateOutcome::DenyMalformed;
    }
    if !needs_known {
        return GateOutcome::DeferNeedsUnknown;
    }
    if inalienable_action {
        return GateOutcome::DenyInalienable;
    }
    if any_inalienable(persons) {
        return GateOutcome::DenyInalienable;
    }
    if !current || any_stale(persons) {
        return GateOutcome::DeferStale;
    }
    match first_missing(persons) {
        Missing::No => GateOutcome::Allow,
        Missing::Missing => GateOutcome::DeferMissing,
        Missing::Disavowed => GateOutcome::DeferDisavowed,
    }
}

/// The refusal reported for an outcome; `None` for ALLOW.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r == Option::<Refusal>::None) == (o == GateOutcome::Allow),
        (r == Some(Refusal::InalienableRight)) == (o == GateOutcome::DenyInalienable),
        (r == Some(Refusal::MalformedRequest)) == (o == GateOutcome::DenyMalformed),
))]
pub fn outcome_refusal(o: GateOutcome) -> Option<Refusal> {
    match o {
        GateOutcome::Allow => None,
        GateOutcome::DenyMalformed => Some(Refusal::MalformedRequest),
        GateOutcome::DeferNeedsUnknown => Some(Refusal::NeedsUnknown),
        GateOutcome::DenyInalienable => Some(Refusal::InalienableRight),
        GateOutcome::DeferStale => Some(Refusal::SourcesStale),
        GateOutcome::DeferMissing => Some(Refusal::ConsentMissing),
        GateOutcome::DeferDisavowed => Some(Refusal::ConsentDisavowed),
    }
}

// ── Verus specification (status/refine-fdk.md) ─────────────────────────────────────────────
// Written as the rules read, not as the code runs: `s_has` / `s_any_*` / `s_all_valid` are the
// plain recursive predicates, and `s_gate` is the decision table of `CoreV2.decideN` over them.
#[cfg(verus_keep_ghost)]
verus! {

#[verifier::external_type_specification]
pub struct ExRefusal(Refusal);

/// Some record of the list has class `c`.
pub open spec fn s_has(r: Records, c: RecClass) -> bool
    decreases r,
{
    match r {
        Records::Nil => false,
        Records::Cons(x, tl) => x == c || s_has(*tl, c),
    }
}

pub open spec fn s_any_inalienable(ps: Persons) -> bool
    decreases ps,
{
    match ps {
        Persons::Nil => false,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => s_any_inalienable(*tl),
            PersonScan::Read(rs) => s_has(rs, RecClass::Inalienable) || s_any_inalienable(*tl),
        },
    }
}

pub open spec fn s_any_stale(ps: Persons) -> bool
    decreases ps,
{
    match ps {
        Persons::Nil => false,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => true,
            PersonScan::Read(rs) => s_has(rs, RecClass::Stale) || s_any_stale(*tl),
        },
    }
}

/// Every readable needed person has a valid record.
pub open spec fn s_all_valid(ps: Persons) -> bool
    decreases ps,
{
    match ps {
        Persons::Nil => true,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => s_all_valid(*tl),
            PersonScan::Read(rs) => s_has(rs, RecClass::Valid) && s_all_valid(*tl),
        },
    }
}

pub open spec fn s_first_missing(ps: Persons) -> Missing
    decreases ps,
{
    match ps {
        Persons::Nil => Missing::No,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => s_first_missing(*tl),
            PersonScan::Read(rs) => if s_has(rs, RecClass::Valid) {
                s_first_missing(*tl)
            } else if s_has(rs, RecClass::Disavowed) {
                Missing::Disavowed
            } else {
                Missing::Missing
            },
        },
    }
}

/// `s_first_missing` is `No` exactly when every readable person has a valid record.
pub proof fn lemma_first_missing_no(ps: Persons)
    ensures
        (s_first_missing(ps) == Missing::No) == s_all_valid(ps),
    decreases ps,
{
    match ps {
        Persons::Nil => {},
        Persons::Cons(p, tl) => {
            lemma_first_missing_no(*tl);
        },
    }
}

pub open spec fn s_gate(
    malformed: bool,
    needs_known: bool,
    inalienable_action: bool,
    current: bool,
    ps: Persons,
) -> GateOutcome {
    if malformed {
        GateOutcome::DenyMalformed
    } else if !needs_known {
        GateOutcome::DeferNeedsUnknown
    } else if inalienable_action || s_any_inalienable(ps) {
        GateOutcome::DenyInalienable
    } else if !current || s_any_stale(ps) {
        GateOutcome::DeferStale
    } else {
        match s_first_missing(ps) {
            Missing::No => GateOutcome::Allow,
            Missing::Missing => GateOutcome::DeferMissing,
            Missing::Disavowed => GateOutcome::DeferDisavowed,
        }
    }
}

} // verus!
