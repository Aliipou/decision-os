//! The PEP's decision after the signature and the binding are checked: rows 15 to 25 of
//! the refusal table in `design/pep.md`, in that order, and the one-time spend.
//!
//! This module is the part of the PEP that is proved (design/refine-pep.md):
//! - Lean: the Aeneas translation of these functions refines `formal/pep/Pep.lean`
//!   (`verif/pep-refine/Refinement.lean`, CI `.github/workflows/refine-pep.yml`);
//! - Verus: the specs below, in this file, gated on `cfg(verus_keep_ghost)` (a cfg that only
//!   the Verus driver sets), so a cargo build never sees them.
//!
//! It is written in the subset both tools translate: no closures, iterators, `?`, `==` on
//! foreign types, strings or panics; the slice is walked with an index loop. The I/O the
//! rows need (revocation source, audit sink, spent store) goes through [`Ports`], so the
//! order of the calls is part of what is proved: the store is touched only after every
//! other row has passed and the intent entry is durable.

use crate::code::Code;
use dos_core::store::{Spend, StoreError};
use dos_core::verdict::Verdict;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// What rows 15 to 23 need from the verified decision and the parsed action. Built by
/// `check::run` (pure lookups only; nothing here is I/O). An `Option<Code>` row field is
/// that row's outcome: `None` passes, `Some(code)` refuses with `code`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Facts {
    /// Row 15: the signed verdict (`DENY` if missing or off-lattice).
    pub signed: Verdict,
    /// Row 17: the signed token is present and equals the presented one.
    pub token: Option<Code>,
    /// Row 18.
    pub issued_at: i64,
    /// Row 19: `None` if the signed expiry is missing or not an integer.
    pub expires_at: Option<i64>,
    /// Row 20: signed capability equals the action's, and names a tool.
    pub capability: Option<Code>,
    /// Row 21: the signed epoch.
    pub epoch: u64,
    /// Row 22: the tool is in the signed `containment.allowed_tools`.
    pub contain_ok: bool,
    /// Row 23: a signed `transformed_payload` is present.
    pub has_transformed: bool,
    /// The payload to run has a JCS encoding (its digest goes into the intent entry).
    pub payload: Option<Code>,
}

/// The I/O of rows 21, 24 and 25. `&mut self`: each call may change the world.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Ports: Sized {
    /// Row 21: is the token or a capability revoked? `None`: the source did not answer.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == revoked_answer(*old(self)), *final(self) == revoked_after(*old(self)),
    ))]
    fn any_revoked(&mut self) -> Option<bool>;

    /// Row 21: the minimum epoch for the signing key. `None`: the source did not answer.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == epoch_answer(*old(self)), *final(self) == epoch_after(*old(self)),
    ))]
    fn min_epoch(&mut self) -> Option<u64>;

    /// Row 24: write the intent entry. `true` once it is durable.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == intent_answer(*old(self), verdict), *final(self) == intent_after(*old(self), verdict),
    ))]
    fn intent(&mut self, verdict: Verdict) -> bool;

    /// Row 25: the store's atomic first-spender test (`SpentStore::try_spend`).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == spend_answer(*old(self), expires_at), *final(self) == spend_after(*old(self), expires_at),
    ))]
    fn try_spend(&mut self, expires_at: i64) -> Result<Spend, StoreError>;
}

/// The lattice meet: the more restrictive of `a` and `b` (`Allow < Limit < Contain <
/// Defer < Deny`). Same table as `dos_core::verdict::meet` (equivalence test in `tests`).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == meet_spec(a, b),
))]
pub(crate) fn meet(a: Verdict, b: Verdict) -> Verdict {
    match a {
        Verdict::Deny => Verdict::Deny,
        Verdict::Defer => match b {
            Verdict::Deny => Verdict::Deny,
            _ => Verdict::Defer,
        },
        Verdict::Contain => match b {
            Verdict::Deny => Verdict::Deny,
            Verdict::Defer => Verdict::Defer,
            _ => Verdict::Contain,
        },
        Verdict::Limit => match b {
            Verdict::Allow => Verdict::Limit,
            _ => b,
        },
        Verdict::Allow => b,
    }
}

/// `Allow`, `Limit` and `Contain` permit.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == permits_spec(v),
))]
pub(crate) fn permits(v: Verdict) -> bool {
    match v {
        Verdict::Allow | Verdict::Limit | Verdict::Contain => true,
        Verdict::Defer | Verdict::Deny => false,
    }
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (v == Verdict::Limit),
))]
fn is_limit(v: Verdict) -> bool {
    matches!(v, Verdict::Limit)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (v == Verdict::Contain),
))]
fn is_contain(v: Verdict) -> bool {
    matches!(v, Verdict::Contain)
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (v == Verdict::Defer),
))]
fn is_defer(v: Verdict) -> bool {
    matches!(v, Verdict::Defer)
}

/// The authority verdict met with every evaluator verdict, left to right (`compose_with`),
/// and whether any evaluator said `LIMIT` (row 23).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 == fold_spec(authority, evaluators@),
        r.1 == any_limit_spec(evaluators@),
))]
// Indexing: `i < evaluators.len()` is the loop guard; Lean (no panic) and Verus (the index
// precondition) both prove it in bounds. `get` is avoided because Aeneas does not translate it.
#[allow(clippy::indexing_slicing)]
pub(crate) fn fold_evaluators(authority: Verdict, evaluators: &[Verdict]) -> (Verdict, bool) {
    let mut acc = authority;
    let mut limit = false;
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= evaluators@.len(),
            acc == fold_spec(authority, evaluators@.subrange(0, i as int)),
            limit == any_limit_spec(evaluators@.subrange(0, i as int)),
        decreases evaluators@.len() - i,
    ))]
    while i < evaluators.len() {
        let e = evaluators[i];
        proof! {
            assert(evaluators@.subrange(0, i as int + 1).drop_last() =~= evaluators@.subrange(0, i as int));
        }
        acc = meet(acc, e);
        limit = if limit { true } else { is_limit(e) };
        i += 1;
    }
    proof! {
        assert(evaluators@.subrange(0, evaluators@.len() as int) =~= evaluators@);
    }
    (acc, limit)
}

/// The PEP clock: the larger of the high-water mark and `now` (time never goes back).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if high >= now { high } else { now }),
))]
pub(crate) fn clock_max(high: i64, now: i64) -> i64 {
    if high >= now { high } else { now }
}

/// Rows 15 to 25, in the order of the refusal table. `Ok(v)`: every row passed, the intent
/// entry is durable and this call is the token's first spender; `v` is the effective
/// verdict. The first failing row is the refusal.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r, *final(p)) == admit_spec(*old(p), *f, authority, evaluators@, now),
))]
pub(crate) fn admit<P: Ports>(
    p: &mut P,
    f: &Facts,
    authority: Verdict,
    evaluators: &[Verdict],
    now: i64,
) -> Result<Verdict, Code> {
    // 15, 16
    let (composed, any_limit) = fold_evaluators(authority, evaluators);
    let effective = meet(f.signed, composed);
    if is_defer(effective) {
        return Err(Code::VerdictDefer);
    }
    if !permits(effective) {
        return Err(Code::VerdictDeny);
    }
    // 17
    if let Some(c) = f.token {
        return Err(c);
    }
    // 18, 19
    if f.issued_at > now {
        return Err(Code::NotYetValid);
    }
    let expires_at = match f.expires_at {
        Some(e) => e,
        None => return Err(Code::Expired),
    };
    if now >= expires_at {
        return Err(Code::Expired);
    }
    // 20
    if let Some(c) = f.capability {
        return Err(c);
    }
    // 21
    match p.any_revoked() {
        None => return Err(Code::RevocationUnavailable),
        Some(true) => return Err(Code::Revoked),
        Some(false) => {}
    }
    match p.min_epoch() {
        None => return Err(Code::RevocationUnavailable),
        Some(m) => {
            if f.epoch < m {
                return Err(Code::StaleEpoch);
            }
        }
    }
    // 22
    if is_contain(effective) && !f.contain_ok {
        return Err(Code::ContainNotAllowed);
    }
    // 23: a LIMIT from any input obliges a minimized payload even when a stricter
    // permitting verdict won the meet (E14).
    let limit_owed = is_limit(f.signed) || is_limit(authority) || any_limit;
    if (is_limit(effective) || limit_owed) && !f.has_transformed {
        return Err(Code::LimitWithoutPayload);
    }
    if let Some(c) = f.payload {
        return Err(c);
    }
    // 24
    if !p.intent(effective) {
        return Err(Code::AuditUnavailable);
    }
    // 25
    match p.try_spend(expires_at) {
        Ok(Spend::First) => Ok(effective),
        Ok(Spend::AlreadySpent) => Err(Code::AlreadySpent),
        Err(StoreError::InvalidInput) => Err(Code::BadTokenId),
        Err(StoreError::Unavailable) => Err(Code::SpentStoreUnavailable),
    }
}

/// Expands to nothing in a cargo build; under Verus, `proof!` is vstd's ghost block.
#[cfg(not(verus_keep_ghost))]
macro_rules! proof {
    ($($t:tt)*) => {};
}
#[cfg(not(verus_keep_ghost))]
use proof;

// ---------------------------------------------------------------------------------------
// Specification (Verus only). The model is formal/pep/Pep.lean: `meet_spec`, `fold_spec`
// and `final_spec` are `Pep.meet`, `Pep.composeWith` and `Pep.final`; `admit_spec` is the
// refusal table of design/pep.md rows 15 to 25 over an abstract world, and the lemmas at the
// end are the PepOblig facts the stack theorem needs.
// ---------------------------------------------------------------------------------------
#[cfg(verus_keep_ghost)]
verus! {

#[verifier::external_type_specification]
pub struct ExVerdict(Verdict);

#[verifier::external_type_specification]
pub struct ExSpend(Spend);

#[verifier::external_type_specification]
pub struct ExStoreError(StoreError);

/// `Pep.rank`.
pub(crate) open spec fn rank(v: Verdict) -> int {
    match v {
        Verdict::Allow => 0,
        Verdict::Limit => 1,
        Verdict::Contain => 2,
        Verdict::Defer => 3,
        Verdict::Deny => 4,
    }
}

/// `Pep.meet`: `if rank b <= rank a then a else b`.
pub(crate) open spec fn meet_spec(a: Verdict, b: Verdict) -> Verdict {
    if rank(b) <= rank(a) { a } else { b }
}

/// `Pep.permitting`.
pub(crate) open spec fn permits_spec(v: Verdict) -> bool {
    v == Verdict::Allow || v == Verdict::Limit || v == Verdict::Contain
}

/// `Pep.composeWith authority evs` (`List.foldl meet authority evs`).
pub(crate) open spec fn fold_spec(a: Verdict, s: Seq<Verdict>) -> Verdict
    decreases s.len(),
{
    if s.len() == 0 { a } else { meet_spec(fold_spec(a, s.drop_last()), s.last()) }
}

pub(crate) open spec fn any_limit_spec(s: Seq<Verdict>) -> bool {
    exists|i: int| 0 <= i < s.len() && s[i] == Verdict::Limit
}

/// `Pep.final signed authority evs`.
pub(crate) open spec fn final_spec(signed: Verdict, authority: Verdict, s: Seq<Verdict>) -> Verdict {
    meet_spec(signed, fold_spec(authority, s))
}

// The world behind `Ports`: each call's answer and the world after it are functions of the
// world before (uninterpreted: nothing is assumed about the stores).
pub(crate) uninterp spec fn revoked_answer<P>(p: P) -> Option<bool>;
pub(crate) uninterp spec fn revoked_after<P>(p: P) -> P;
pub(crate) uninterp spec fn epoch_answer<P>(p: P) -> Option<u64>;
pub(crate) uninterp spec fn epoch_after<P>(p: P) -> P;
pub(crate) uninterp spec fn intent_answer<P>(p: P, v: Verdict) -> bool;
pub(crate) uninterp spec fn intent_after<P>(p: P, v: Verdict) -> P;
pub(crate) uninterp spec fn spend_answer<P>(p: P, exp: i64) -> Result<Spend, StoreError>;
pub(crate) uninterp spec fn spend_after<P>(p: P, exp: i64) -> P;

/// Rows 23 to 25, once rows 15 to 22 have passed (`p` is the world after row 21).
pub(crate) open spec fn tail_spec<P>(p: P, f: Facts, eff: Verdict, owed: bool, exp: i64) -> (Result<Verdict, Code>, P) {
    if (eff == Verdict::Limit || owed) && !f.has_transformed {
        (Err(Code::LimitWithoutPayload), p)
    } else if f.payload is Some {
        (Err(f.payload->Some_0), p)
    } else if !intent_answer(p, eff) {
        (Err(Code::AuditUnavailable), intent_after(p, eff))
    } else {
        let p3 = intent_after(p, eff);
        let p4 = spend_after(p3, exp);
        match spend_answer(p3, exp) {
            Ok(Spend::First) => (Ok(eff), p4),
            Ok(Spend::AlreadySpent) => (Err(Code::AlreadySpent), p4),
            Err(StoreError::InvalidInput) => (Err(Code::BadTokenId), p4),
            Err(StoreError::Unavailable) => (Err(Code::SpentStoreUnavailable), p4),
        }
    }
}

/// The refusal table, rows 15 to 25 (design/pep.md), with the world each row leaves.
pub(crate) open spec fn admit_spec<P>(p: P, f: Facts, authority: Verdict, evs: Seq<Verdict>, now: i64) -> (Result<Verdict, Code>, P) {
    let eff = final_spec(f.signed, authority, evs);
    let owed = f.signed == Verdict::Limit || authority == Verdict::Limit || any_limit_spec(evs);
    if eff == Verdict::Defer {
        (Err(Code::VerdictDefer), p)
    } else if !permits_spec(eff) {
        (Err(Code::VerdictDeny), p)
    } else if f.token is Some {
        (Err(f.token->Some_0), p)
    } else if f.issued_at > now {
        (Err(Code::NotYetValid), p)
    } else if f.expires_at is None {
        (Err(Code::Expired), p)
    } else if now >= f.expires_at->Some_0 {
        (Err(Code::Expired), p)
    } else if f.capability is Some {
        (Err(f.capability->Some_0), p)
    } else {
        let exp = f.expires_at->Some_0;
        let p1 = revoked_after(p);
        match revoked_answer(p) {
            None => (Err(Code::RevocationUnavailable), p1),
            Some(true) => (Err(Code::Revoked), p1),
            Some(false) => {
                let p2 = epoch_after(p1);
                match epoch_answer(p1) {
                    None => (Err(Code::RevocationUnavailable), p2),
                    Some(m) => if f.epoch < m {
                        (Err(Code::StaleEpoch), p2)
                    } else if eff == Verdict::Contain && !f.contain_ok {
                        (Err(Code::ContainNotAllowed), p2)
                    } else {
                        tail_spec(p2, f, eff, owed, exp)
                    },
                }
            },
        }
    }
}

// ---- PepOblig facts, proved over the table (hence over the code, by `admit`'s ensures) ----

/// Grant: the final verdict permits, and so do the signed, the authority and every evaluator
/// verdict (`Pep.final_permitting`); the token is unexpired at the PEP clock; the store answered
/// "first spender" to a spend with the signed expiry.
pub(crate) proof fn lemma_grant<P>(p: P, f: Facts, authority: Verdict, evs: Seq<Verdict>, now: i64)
    requires
        admit_spec(p, f, authority, evs, now).0 is Ok,
    ensures
        permits_spec(final_spec(f.signed, authority, evs)),
        permits_spec(f.signed),
        permits_spec(authority),
        forall|i: int| 0 <= i < evs.len() ==> permits_spec(#[trigger] evs[i]),
        f.expires_at is Some,
        f.issued_at <= now < f.expires_at->Some_0,
        admit_spec(p, f, authority, evs, now).0 == Ok::<Verdict, Code>(final_spec(f.signed, authority, evs)),
{
    lemma_fold_permits(authority, evs);
}

/// `Pep.final_permitting` for the fold: it permits only if the start and every element do.
pub(crate) proof fn lemma_fold_permits(a: Verdict, s: Seq<Verdict>)
    ensures
        permits_spec(fold_spec(a, s)) ==> permits_spec(a) && forall|i: int| 0 <= i < s.len() ==> permits_spec(#[trigger] s[i]),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_fold_permits(a, s.drop_last());
        assert forall|i: int| 0 <= i < s.len() && permits_spec(fold_spec(a, s)) implies permits_spec(#[trigger] s[i]) by {
            if i < s.len() - 1 {
                assert(s[i] == s.drop_last()[i]);
            }
        }
    }
}

/// Store down: a spend the store cannot answer refuses with `spent_store_unavailable`
/// (`Pep.store_down_refuses`), and so does a spend of a held token (`Pep.held_refuses`):
/// only `Spend::First` grants.
pub(crate) proof fn lemma_only_first_grants<P>(p: P, f: Facts, authority: Verdict, evs: Seq<Verdict>, now: i64)
    ensures
        admit_spec(p, f, authority, evs, now).0 is Ok ==> {
            let p2 = epoch_after(revoked_after(p));
            let eff = final_spec(f.signed, authority, evs);
            spend_answer(intent_after(p2, eff), f.expires_at->Some_0) == Ok::<Spend, StoreError>(Spend::First)
        },
{
}

/// A refusal before row 25 never reaches the store: the world is left by the calls of the
/// rows before it only (no spend, no intent).
pub(crate) proof fn lemma_refused_early_no_spend<P>(p: P, f: Facts, authority: Verdict, evs: Seq<Verdict>, now: i64)
    ensures ({
        let r = admit_spec(p, f, authority, evs, now);
        let eff = final_spec(f.signed, authority, evs);
        let p2 = epoch_after(revoked_after(p));
        (r.0 == Err::<Verdict, Code>(Code::VerdictDefer) || r.0 == Err::<Verdict, Code>(Code::VerdictDeny)
            || r.0 == Err::<Verdict, Code>(Code::NotYetValid) || r.0 == Err::<Verdict, Code>(Code::Expired))
            && f.token is None && f.capability is None && f.payload is None
            ==> r.1 == p
    }),
{
}

/// Non-vacuity: with a world whose stores answer "not revoked", epoch 0, intent durable and
/// "first spender", an ALLOW decision is granted; with "already spent" it is refused.
pub(crate) proof fn lemma_witnesses<P>(p: P, f: Facts, now: i64, e: i64)
    requires
        f.signed == Verdict::Allow,
        f.token is None,
        f.capability is None,
        f.payload is None,
        f.issued_at <= now,
        f.expires_at == Some(e),
        now < e,
        f.epoch == 0,
        revoked_answer(p) == Some(false),
        epoch_answer(revoked_after(p)) == Some(0u64),
        intent_answer(epoch_after(revoked_after(p)), Verdict::Allow),
    ensures
        spend_answer(intent_after(epoch_after(revoked_after(p)), Verdict::Allow), e) == Ok::<Spend, StoreError>(Spend::First)
            ==> admit_spec(p, f, Verdict::Allow, Seq::<Verdict>::empty(), now).0 == Ok::<Verdict, Code>(Verdict::Allow),
        spend_answer(intent_after(epoch_after(revoked_after(p)), Verdict::Allow), e) == Ok::<Spend, StoreError>(Spend::AlreadySpent)
            ==> admit_spec(p, f, Verdict::Allow, Seq::<Verdict>::empty(), now).0 == Err::<Verdict, Code>(Code::AlreadySpent),
        admit_spec(p, f, Verdict::Deny, Seq::<Verdict>::empty(), now).0 == Err::<Verdict, Code>(Code::VerdictDeny),
{
}

} // verus!
