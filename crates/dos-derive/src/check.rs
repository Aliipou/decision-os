//! TRUSTED checker. Pure and total: no I/O, no search, no `unsafe`, no `unwrap`/`expect`/
//! `panic`, no indexing. Work is bounded by `MAX_STEPS * (MAX_PREMISES + |facts|)`.
//!
//! What each part implements (CoreV2.lean definition, spec `formal-core-v2.md` section 6):
//!
//! | Checker part | CoreV2.lean | Spec 6 step |
//! |---|---|---|
//! | `rules` equals [`RULE_SET`] | (the rule set itself) | 1 |
//! | `fact` step: value is in the fact list | `g ∈ db.grants`, `(r, h) ∈ db.titles`, ... | 2 |
//! | `root_link` | `RootLink` | 3, 4 |
//! | `link` | `Link` (and so `ChainOK`) | 3, 4 |
//! | `authorized` | `Authorized` | 3, 5 |
//! | `trusted` | `Trusted` | 3 |
//! | `ownership_clear` | `OwnershipClear` | 3, 5 |
//! | `valid_consent` | `ValidConsent` | 3, 4 |
//! | `consents_ok` | `ConsentsOK` (persons enumerated by the checker) | 5 |
//! | `allow` | `evaluate_allow_iff` (rows 1 to 7) | 4, 5 |
//! | refusal claims | `evaluate` rows 1 to 6 | 6 |
//!
//! ALLOW is accepted only through an `allow` step whose every premise was re-derived here from
//! positive facts in the set. The only negations evaluated are over blocking facts (revocations,
//! achieved, breaches, consent revocations, denies), as in CoreV2.lean: no permission is ever
//! inferred from the absence of a grant, title, consent or machine-owner fact.

use crate::derivation::{Derivation, Fact, Step, rule};
use crate::model::{
    self, DeferReason, DenyReason, Facts, Grant, Id, Policy, RULE_SET, Request, Verdict,
};

/// Most steps a derivation may have.
pub const MAX_STEPS: usize = 256;
/// Most premises one step may have.
pub const MAX_PREMISES: usize = 64;

/// Why a derivation was refused. `step` is the index of the offending step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
    /// The derivation or the policy names another rule set.
    RuleSetMismatch,
    /// More than [`MAX_STEPS`] steps or more than [`MAX_PREMISES`] premises in a step.
    TooLarge,
    /// A rule name this checker does not know.
    UnknownRule { step: usize },
    /// A premise refers to the step itself or to a later step.
    Cycle { step: usize, premise: usize },
    /// A `fact` step cites a fact that is not in the fact set.
    FactNotInSet { step: usize },
    /// Wrong number, kind or order of premises, or a fact on a non-`fact` step.
    Malformed { step: usize },
    /// The premises have the right shape but the rule's side conditions fail.
    RuleFails { step: usize },
    /// A step that the root does not use.
    UnusedStep { step: usize },
    /// The last step is not the root the claim needs (`allow`, or `authorized` for a refusal).
    MissingRoot,
    /// The claimed verdict is not the one that follows from the facts and the steps.
    ConclusionMismatch,
    /// A claim this checker does not handle (`DEFER(no_permissible_option)` is `choose`).
    Unsupported,
}

/// What a step proves. Computed here, never read from the derivation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Atom {
    Fact(Fact),
    ChainOk(Grant),
    Authorized,
    Trusted,
    OwnershipClear,
    ValidConsent(Id),
    ConsentsOk,
    Allow,
}

/// Replay `d` against `policy`, `facts` and `request`. `Ok(v)` means `v` is the verdict
/// that follows; it equals `d.claim`. Any doubt is an `Err`, which the caller must treat as
/// a refusal.
pub fn check(
    policy: &Policy,
    facts: &Facts,
    request: &Request,
    d: &Derivation,
) -> Result<Verdict, CheckError> {
    if d.rules != RULE_SET || policy.rules != RULE_SET {
        return Err(CheckError::RuleSetMismatch);
    }
    if d.steps.len() > MAX_STEPS {
        return Err(CheckError::TooLarge);
    }
    let mut atoms: Vec<Atom> = Vec::with_capacity(d.steps.len());
    for (i, s) in d.steps.iter().enumerate() {
        let a = step(policy, facts, request, &atoms, i, s)?;
        atoms.push(a);
    }
    all_used(&d.steps)?;
    match d.claim {
        Verdict::Allow => match atoms.last() {
            Some(Atom::Allow) => Ok(Verdict::Allow),
            _ => Err(CheckError::MissingRoot),
        },
        Verdict::Defer(DeferReason::NoPermissibleOption) => Err(CheckError::Unsupported),
        claim => {
            let authorized = match atoms.last() {
                None => false,
                Some(Atom::Authorized) => true,
                Some(_) => return Err(CheckError::MissingRoot),
            };
            refusal(policy, facts, request, authorized, claim)
        }
    }
}

/// Spec 6 step 6. The rows of `CoreV2.evaluate` in order. Rows 1, 2, 3, 5, 6 are decided
/// here from the request, the policy (blocking facts) and bounded lookups in the fact set;
/// row 4 (`Authorized`) only from a checked `authorized` step, never by search. With no
/// such step the checker can only accept `DENY(no_grant)`: refusing is always safe, and a
/// missing grant is a known absence under the closed world.
fn refusal(
    p: &Policy,
    f: &Facts,
    a: &Request,
    authorized: bool,
    claim: Verdict,
) -> Result<Verdict, CheckError> {
    let follows = if model::hard_denied(p, a) {
        Verdict::Deny(DenyReason::Forbidden)
    } else if !model::trusted(a.src) {
        Verdict::Deny(DenyReason::UntrustedInstruction)
    } else if !model::ownership_clear(f, a) {
        Verdict::Defer(DeferReason::OwnershipUnclear)
    } else if !authorized {
        Verdict::Deny(DenyReason::NoGrant)
    } else if model::learned_denied(p, a) {
        Verdict::Defer(DeferReason::RuleConflict)
    } else if !model::consents_ok(f, a) {
        Verdict::Defer(DeferReason::ConsentMissing)
    } else {
        // Every row passes: the facts prove ALLOW, so the refusal claim does not follow.
        return Err(CheckError::ConclusionMismatch);
    };
    if follows == claim {
        Ok(claim)
    } else {
        Err(CheckError::ConclusionMismatch)
    }
}

/// Every step must be reachable from the last one (the root). Premises point backwards, so
/// one backward pass marks everything reachable.
fn all_used(steps: &[Step]) -> Result<(), CheckError> {
    let mut used = vec![false; steps.len()];
    if let Some(last) = used.last_mut() {
        *last = true;
    }
    for (i, s) in steps.iter().enumerate().rev() {
        if !used.get(i).copied().unwrap_or(false) {
            return Err(CheckError::UnusedStep { step: i });
        }
        for p in &s.premises {
            if let Some(u) = used.get_mut(*p) {
                *u = true;
            }
        }
    }
    Ok(())
}

/// Check one step and compute what it proves.
fn step(
    p: &Policy,
    f: &Facts,
    a: &Request,
    earlier: &[Atom],
    i: usize,
    s: &Step,
) -> Result<Atom, CheckError> {
    if s.premises.len() > MAX_PREMISES {
        return Err(CheckError::TooLarge);
    }
    let mut prem: Vec<&Atom> = Vec::with_capacity(s.premises.len());
    for &j in &s.premises {
        // `earlier` holds exactly the steps before `i`, so `j >= i` is not found.
        match earlier.get(j) {
            Some(x) if j < i => prem.push(x),
            _ => {
                return Err(CheckError::Cycle {
                    step: i,
                    premise: j,
                });
            }
        }
    }
    let malformed = CheckError::Malformed { step: i };
    let fails = CheckError::RuleFails { step: i };
    let ok = |cond: bool, atom: Atom| if cond { Ok(atom) } else { Err(fails.clone()) };
    if s.rule == rule::FACT {
        return match (&s.fact, prem.as_slice()) {
            (Some(x), []) if in_set(f, x) => Ok(Atom::Fact(x.clone())),
            (Some(_), []) => Err(CheckError::FactNotInSet { step: i }),
            _ => Err(malformed),
        };
    }
    if s.fact.is_some() {
        return Err(malformed);
    }
    match s.rule.as_str() {
        // CoreV2.RootLink: g ∈ grants (premise), Active, Covers, parent = none,
        // grantor = principal, principal ∈ persons (premise), (res, principal) ∈ titles (premise).
        rule::ROOT_LINK => match prem.as_slice() {
            [
                Atom::Fact(Fact::Grant(g)),
                Atom::Fact(Fact::Person(h)),
                Atom::Fact(Fact::Title(r, t)),
            ] => ok(
                model::active(f, g, a.time)
                    && model::covers(g, a)
                    && g.parent.is_none()
                    && g.grantor == a.principal
                    && *h == a.principal
                    && *r == a.res
                    && *t == a.principal,
                Atom::ChainOk(g.clone()),
            ),
            _ => Err(malformed),
        },
        // CoreV2.Link g p, with ChainOK (p :: rest) as the second premise.
        rule::LINK => match prem.as_slice() {
            [Atom::Fact(Fact::Grant(g)), Atom::ChainOk(par)] => {
                ok(model::link(f, a, g, par), Atom::ChainOk(g.clone()))
            }
            _ => Err(malformed),
        },
        // CoreV2.Authorized: machine (actor, h) with h ∈ persons, chain head grantee = actor.
        rule::AUTHORIZED => match prem.as_slice() {
            [
                Atom::Fact(Fact::Machine(m, h)),
                Atom::Fact(Fact::Person(q)),
                Atom::ChainOk(g),
            ] => ok(
                *m == a.actor && h == q && g.grantee == a.actor,
                Atom::Authorized,
            ),
            _ => Err(malformed),
        },
        // CoreV2.Trusted.
        rule::TRUSTED => match prem.as_slice() {
            [] => ok(model::trusted(a.src), Atom::Trusted),
            _ => Err(malformed),
        },
        // CoreV2.OwnershipClear: effects known, one title premise per touched resource.
        rule::OWNERSHIP_CLEAR => {
            let touched = model::res(a);
            let mut cited: Vec<Id> = Vec::with_capacity(prem.len());
            for x in &prem {
                match x {
                    Atom::Fact(Fact::Title(r, _)) if touched.contains(r) => cited.push(*r),
                    _ => return Err(malformed),
                }
            }
            ok(
                a.effects.is_some() && touched.iter().all(|r| cited.contains(r)),
                Atom::OwnershipClear,
            )
        }
        // CoreV2.ValidConsent: the record (premise) matches the action and its interval, and
        // the blocking source has no revocation as of t.
        rule::VALID_CONSENT => match prem.as_slice() {
            [Atom::Fact(Fact::Consent(c))] => ok(
                model::consent_record_ok(c, a) && !model::consent_revoked(f, c.person, a),
                Atom::ValidConsent(c.person),
            ),
            _ => Err(malformed),
        },
        // CoreV2.ConsentsOK: the checker enumerates who needs to consent from the title set,
        // so an omitted person fails (spec 6 step 5).
        rule::CONSENTS_OK => {
            let mut have: Vec<Id> = Vec::with_capacity(prem.len());
            for x in &prem {
                match x {
                    Atom::ValidConsent(h) => have.push(*h),
                    _ => return Err(malformed),
                }
            }
            ok(
                model::needs_consent(f, a).iter().all(|h| have.contains(h)),
                Atom::ConsentsOk,
            )
        }
        // evaluate_allow_iff: ¬HardDenied ∧ Trusted ∧ OwnershipClear ∧ Authorized ∧
        // ¬LearnedDenied ∧ ConsentsOK. The two negations query the policy's denies.
        rule::ALLOW => match prem.as_slice() {
            [
                Atom::Trusted,
                Atom::OwnershipClear,
                Atom::Authorized,
                Atom::ConsentsOk,
            ] => ok(
                !model::hard_denied(p, a) && !model::learned_denied(p, a),
                Atom::Allow,
            ),
            _ => Err(malformed),
        },
        _ => Err(CheckError::UnknownRule { step: i }),
    }
}

/// Closed world: a fact exists only as a member of its list.
fn in_set(f: &Facts, x: &Fact) -> bool {
    match x {
        Fact::Person(h) => f.persons.contains(h),
        Fact::Machine(m, h) => f.machines.contains(&(*m, *h)),
        Fact::Title(r, h) => f.titles.contains(&(*r, *h)),
        Fact::Grant(g) => f.grants.contains(g),
        Fact::Consent(c) => f.consents.contains(c),
    }
}
