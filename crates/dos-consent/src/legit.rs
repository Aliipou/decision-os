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

/// Why the gate defers for missing consent (Lean `decideN`, E-F3-1 decided 2026-12-22): `No`
/// if every readable needed person has a valid consent; else `Disavowed` if ANY readable
/// person without a valid consent has a record that only a disavowal voids; else `Missing`.
/// The answer does not depend on the order of the persons.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(m =>
    ensures m == s_missing_reason(*ps),
    decreases ps,
))]
fn missing_reason(ps: &Persons) -> Missing {
    match ps {
        Persons::Nil => Missing::No,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => missing_reason(tl),
            PersonScan::Read(rs) => {
                if has_valid(rs) {
                    missing_reason(tl)
                } else if has_disavowed(rs) {
                    Missing::Disavowed
                } else {
                    proof! {
                        lemma_all_valid_no_failing(**tl);
                    }
                    match missing_reason(tl) {
                        Missing::Disavowed => Missing::Disavowed,
                        _ => Missing::Missing,
                    }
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
    match missing_reason(persons) {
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

// ── The record judge (E-F3-2): the order of `check_record`'s checks over facts ─────────────
// `gate::record_facts` reads the sources and runs the opaque functions (Ed25519 verification,
// SHA-256 digests and ids, the renderer, identifier equality, the term arithmetic) and records
// each answer as a fact below. `judge_record` applies the checks to those facts in the order of
// the Lean rule `ValidV2`; `gate::check_record` is `judge_record(record_facts(..))`.

/// A registry answer about the record's person, with the consent signature check folded in.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalFact {
    /// The registry could not be read.
    Stale,
    Unknown,
    NotHuman,
    /// A human; `true` if the record's signature verifies under their consent key.
    Human(bool),
}

/// A registry answer about the manifest's requester, with the manifest signature check.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequesterFact {
    Stale,
    Unknown,
    NotHuman,
    /// A human; `None` if the manifest's signature verifies, else the refusal it gave.
    Human(Option<Refusal>),
}

/// The renderer's answer: its refusal, or whether its digest equals the signed one.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderFact {
    Failed(Refusal),
    Digest(bool),
}

/// The manifest the record names, as the store returned it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestFacts {
    /// Its digest is the one the record names and its subject is the record's subject.
    pub matching: bool,
    /// It carries an obligation that waives an inalienable right.
    pub waives: bool,
    pub requester: RequesterFact,
    pub complete: bool,
    /// It discloses every required disclosure (and the irreversible risk when needed).
    pub discloses_all: bool,
    pub render: RenderFact,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestFact {
    Stale,
    Absent,
    Present(ManifestFacts),
}

/// The identity provider of one capacity attestation.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdpFact {
    Stale,
    /// Not listed: the attestation is ignored.
    Unknown,
    /// Listed; `true` if the attestation's signature verifies under its key.
    Known(bool),
}

/// One capacity attestation of the person.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapFact {
    pub idp: IdpFact,
    pub person_eq: bool,
    pub human: bool,
    pub adult: bool,
    pub guardianship: bool,
    pub not_before: i64,
    pub expires: i64,
}

// No derives on the recursive lists (see `Records`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Caps {
    Nil,
    Cons(CapFact, Box<Caps>),
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum CapsFact {
    Stale,
    Read(Caps),
}

/// Fraud findings: unreadable, or whether an established finding about this consent exists.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FraudFact {
    Stale,
    Read(bool),
}

/// One received revocation. `well_formed`: it names this consent and person and its signature
/// verifies under one of the person's keys.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocFact {
    pub well_formed: bool,
    pub stated: i64,
    pub received: i64,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Revocs {
    Nil,
    Cons(RevocFact, Box<Revocs>),
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum RevocsFact {
    Stale,
    Read(Revocs),
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsesFact {
    Stale,
    Read(u64),
}

/// One received disavowal of the person. `well_formed`: it is the person's and its signature
/// verifies under one of their keys. `names_this`: a scope `One(x)` with `x` = this consent.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisavFact {
    pub well_formed: bool,
    pub received: i64,
    pub all: bool,
    pub names_this: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Disavs {
    Nil,
    Cons(DisavFact, Box<Disavs>),
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum DisavsFact {
    Stale,
    Read(Disavs),
}

/// Everything `check_record` needs about one record of one needed person.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RecordFacts {
    /// The record names this person.
    pub person_matches: bool,
    pub principal: PrincipalFact,
    /// Per-act: bound to this fingerprint; standing: to this scope.
    pub bound: bool,
    pub manifest: ManifestFact,
    /// The record is tagged inalienable.
    pub inalienable_class: bool,
    /// The record is terminable at will.
    pub at_will: bool,
    /// The person is the acting agent.
    pub is_actor: bool,
    pub per_act_only: bool,
    pub standing: bool,
    pub issued: i64,
    pub since: i64,
    pub upto: i64,
    pub now: i64,
    pub caps: CapsFact,
    /// The consent id could be computed (`None`), else the refusal.
    pub id: Option<Refusal>,
    pub fraud: FraudFact,
    pub revocations: RevocsFact,
    pub uses: UsesFact,
    pub max_uses: u64,
    pub disavowals: DisavsFact,
}

/// `upto - since <= cap` for `since < upto`, without overflow.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    requires 0 < cap,
    ensures b == (upto - since <= cap),
))]
fn len_within(since: i64, upto: i64, cap: i64) -> bool {
    if since > i64::MAX - cap {
        true
    } else {
        upto <= since + cap
    }
}

/// The term is well formed (`Consent::term_ok`, Lean `TermOK`): a positive length within the
/// mode's cap, the mode's use rule, and not issued after it starts.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_term_rule(standing, issued, since, upto, max_uses),
))]
// `1 <= n && n <= 1000`, not `(1..=1000).contains(&n)`: RangeInclusive is outside the Aeneas subset.
#[allow(clippy::manual_range_contains)]
pub fn term_rule(standing: bool, issued: i64, since: i64, upto: i64, max_uses: u64) -> bool {
    if since >= upto || issued > since {
        return false;
    }
    // The caps are literals (`record::MAX_STANDING_TERM_MS` = 90 days, `MAX_STANDING_USES`,
    // `MAX_ACT_TERM_MS` = 24 h) so the extraction carries the numbers; the test
    // `judge_term_rule_equals_the_old_term_ok` pins them to the record constants.
    if standing {
        len_within(since, upto, 7_776_000_000) && 1 <= max_uses && max_uses <= 1000
    } else {
        len_within(since, upto, 86_400_000) && max_uses == 1
    }
}

/// The attestation holds for the person at `t` (`Capacity::holds_at`, signed by a listed idp).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b => ensures b == s_cap_holds(*c, t)))]
fn cap_holds(c: &CapFact, t: i64) -> bool {
    match c.idp {
        IdpFact::Known(true) => {}
        _ => return false,
    }
    c.person_eq && c.human && c.adult && !c.guardianship && c.not_before <= t && t < c.expires
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b => ensures b == s_caps_stale(*l), decreases l))]
fn caps_stale(l: &Caps) -> bool {
    match l {
        Caps::Nil => false,
        Caps::Cons(c, tl) => match c.idp {
            IdpFact::Stale => true,
            _ => caps_stale(tl),
        },
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b => ensures b == s_caps_hold(*l, t), decreases l))]
fn caps_hold(l: &Caps, t: i64) -> bool {
    match l {
        Caps::Nil => false,
        Caps::Cons(c, tl) => {
            if cap_holds(c, t) {
                true
            } else {
                caps_hold(tl, t)
            }
        }
    }
}

/// Revocations in store order: the first malformed one is a corrupt source, the first one
/// effective at `now` (future-only: `max(stated, received)`) revokes.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_revocs(*l, now), decreases l))]
fn revocs_verdict(l: &Revocs, now: i64) -> Option<Refusal> {
    match l {
        Revocs::Nil => None,
        Revocs::Cons(r, tl) => {
            if !r.well_formed {
                return Some(Refusal::SourcesStale);
            }
            let effective = if r.stated < r.received {
                r.received
            } else {
                r.stated
            };
            if effective <= now {
                return Some(Refusal::Revoked);
            }
            revocs_verdict(tl, now)
        }
    }
}

/// Disavowals in store order: the first malformed one is a corrupt source, the first one that
/// covers this consent (received by `now`; all consents issued by then, or this one) voids it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_disavs(*l, issued, now), decreases l))]
fn disavs_verdict(l: &Disavs, issued: i64, now: i64) -> Option<Refusal> {
    match l {
        Disavs::Nil => None,
        Disavs::Cons(d, tl) => {
            if !d.well_formed {
                return Some(Refusal::SourcesStale);
            }
            let scope = if d.all {
                issued <= d.received
            } else {
                d.names_this
            };
            if d.received <= now && scope {
                return Some(Refusal::ConsentDisavowed);
            }
            disavs_verdict(tl, issued, now)
        }
    }
}

/// `check_record` over facts: `None` = a valid consent, else why not (Lean `ValidV2`, checks in
/// the Rust order; a signed waiver is reported before anything that can fail later, E-B7).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == s_judge(*f),
        // A valid consent has positive support for every check.
        r == Option::<Refusal>::None ==> f.person_matches && f.principal == PrincipalFact::Human(true)
            && f.bound && !f.inalienable_class && f.at_will && !f.is_actor
            && !(f.per_act_only && f.standing) && s_term_ok(*f) && f.issued <= f.now
            && f.since <= f.now && f.now < f.upto,
        // A signed, bound record that touches an inalienable right is DENY material (E-B7).
        f.person_matches && f.principal == PrincipalFact::Human(true) && f.bound
            && !(f.manifest is Stale) && (f.inalienable_class || !f.at_will)
            ==> r == Some(Refusal::InalienableRight),
))]
pub fn judge_record(f: &RecordFacts) -> Option<Refusal> {
    if !f.person_matches {
        return Some(Refusal::BindingMismatch);
    }
    match f.principal {
        PrincipalFact::Stale => return Some(Refusal::SourcesStale),
        PrincipalFact::Unknown => return Some(Refusal::UnknownPerson),
        PrincipalFact::NotHuman => return Some(Refusal::PrincipalNotHuman),
        PrincipalFact::Human(false) => return Some(Refusal::BadSignature),
        PrincipalFact::Human(true) => {}
    }
    if !f.bound {
        return Some(Refusal::BindingMismatch);
    }
    let waives = match &f.manifest {
        ManifestFact::Stale => return Some(Refusal::SourcesStale),
        ManifestFact::Absent => false,
        ManifestFact::Present(m) => m.matching && m.waives,
    };
    if f.inalienable_class || !f.at_will || waives {
        return Some(Refusal::InalienableRight);
    }
    judge_terms(f)
}

// The judge is split into shallow steps (Lean `judgeTerms`, `judgeManifest`, `judgeTail`): one
// long early-return chain makes Aeneas emit Lean nested so deep that its line wrapping breaks the
// indentation-sensitive `match` syntax (refine-fdk CI run 51094806051).

/// The checks after the waiver, before the manifest (Lean `judgeTerms`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_judge_terms(*f)))]
fn judge_terms(f: &RecordFacts) -> Option<Refusal> {
    if f.is_actor {
        return Some(Refusal::PersonIsActor);
    }
    if f.per_act_only && f.standing {
        return Some(Refusal::StandingNotAllowed);
    }
    if !term_rule(f.standing, f.issued, f.since, f.upto, f.max_uses) || f.issued > f.now {
        return Some(Refusal::TermInvalid);
    }
    if f.now < f.since {
        return Some(Refusal::NotYetValid);
    }
    if f.now >= f.upto {
        return Some(Refusal::Expired);
    }
    match &f.manifest {
        ManifestFact::Present(m) => judge_manifest(f, m),
        _ => Some(Refusal::ManifestMissing),
    }
}

/// The manifest checks (Lean `judgeManifest`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_judge_manifest(*f, *m)))]
fn judge_manifest(f: &RecordFacts, m: &ManifestFacts) -> Option<Refusal> {
    if !m.matching {
        return Some(Refusal::ManifestMismatch);
    }
    match m.requester {
        RequesterFact::Stale => return Some(Refusal::SourcesStale),
        RequesterFact::Unknown => return Some(Refusal::ManifestUnsigned),
        RequesterFact::NotHuman => return Some(Refusal::ManifestUnsigned),
        RequesterFact::Human(Some(e)) => return Some(e),
        RequesterFact::Human(None) => {}
    }
    if !m.complete {
        return Some(Refusal::DisclosureIncomplete);
    }
    if !m.discloses_all {
        return Some(Refusal::DisclosureOmitted);
    }
    match m.render {
        RenderFact::Failed(e) => return Some(e),
        RenderFact::Digest(false) => return Some(Refusal::RenderingMismatch),
        RenderFact::Digest(true) => {}
    }
    judge_caps(f)
}

/// Capacity at issue and now (Lean `judgeTail`, first part).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_judge_tail(*f)))]
fn judge_caps(f: &RecordFacts) -> Option<Refusal> {
    match &f.caps {
        CapsFact::Stale => Some(Refusal::SourcesStale),
        CapsFact::Read(l) => {
            if caps_stale(l) {
                return Some(Refusal::SourcesStale);
            }
            if !(caps_hold(l, f.issued) && caps_hold(l, f.now)) {
                return Some(Refusal::NoCapacity);
            }
            judge_sources(f)
        }
    }
}

/// The id, fraud findings and revocations (Lean `judgeTail`, middle part).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_judge_sources(*f)))]
fn judge_sources(f: &RecordFacts) -> Option<Refusal> {
    if let Some(e) = f.id {
        return Some(e);
    }
    match f.fraud {
        FraudFact::Stale => return Some(Refusal::SourcesStale),
        FraudFact::Read(true) => return Some(Refusal::FraudVoided),
        FraudFact::Read(false) => {}
    }
    match &f.revocations {
        RevocsFact::Stale => Some(Refusal::SourcesStale),
        RevocsFact::Read(l) => match revocs_verdict(l, f.now) {
            Some(e) => Some(e),
            None => judge_uses(f),
        },
    }
}

/// Uses and disavowals (Lean `judgeTail`, last part).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == s_judge_uses(*f)))]
fn judge_uses(f: &RecordFacts) -> Option<Refusal> {
    match f.uses {
        UsesFact::Stale => return Some(Refusal::SourcesStale),
        UsesFact::Read(u) => {
            if u >= f.max_uses {
                return Some(Refusal::UsesExhausted);
            }
        }
    }
    match &f.disavowals {
        DisavsFact::Stale => Some(Refusal::SourcesStale),
        DisavsFact::Read(l) => disavs_verdict(l, f.issued, f.now),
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

/// Some readable person has no valid record but a record that only a disavowal voids.
pub open spec fn s_any_failing_disavowed(ps: Persons) -> bool
    decreases ps,
{
    match ps {
        Persons::Nil => false,
        Persons::Cons(p, tl) => match p {
            PersonScan::Unreadable => s_any_failing_disavowed(*tl),
            PersonScan::Read(rs) => (!s_has(rs, RecClass::Valid) && s_has(rs, RecClass::Disavowed))
                || s_any_failing_disavowed(*tl),
        },
    }
}

/// Nobody fails when everybody has a valid record.
pub proof fn lemma_all_valid_no_failing(ps: Persons)
    ensures
        s_all_valid(ps) ==> !s_any_failing_disavowed(ps),
    decreases ps,
{
    match ps {
        Persons::Nil => {},
        Persons::Cons(p, tl) => {
            lemma_all_valid_no_failing(*tl);
        },
    }
}

/// Lean `decideN`'s last two rows, as they read.
pub open spec fn s_missing_reason(ps: Persons) -> Missing {
    if s_all_valid(ps) {
        Missing::No
    } else if s_any_failing_disavowed(ps) {
        Missing::Disavowed
    } else {
        Missing::Missing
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
        match s_missing_reason(ps) {
            Missing::No => GateOutcome::Allow,
            Missing::Missing => GateOutcome::DeferMissing,
            Missing::Disavowed => GateOutcome::DeferDisavowed,
        }
    }
}

pub open spec fn s_term_rule(standing: bool, issued: i64, since: i64, upto: i64, max_uses: u64) -> bool {
    since < upto && issued <= since && if standing {
        upto - since <= 7_776_000_000 && 1 <= max_uses && max_uses <= 1000
    } else {
        upto - since <= 86_400_000 && max_uses == 1
    }
}

pub open spec fn s_term_ok(f: RecordFacts) -> bool {
    s_term_rule(f.standing, f.issued, f.since, f.upto, f.max_uses)
}

pub open spec fn s_cap_holds(c: CapFact, t: i64) -> bool {
    c.idp == IdpFact::Known(true) && c.person_eq && c.human && c.adult && !c.guardianship
        && c.not_before <= t && t < c.expires
}

pub open spec fn s_caps_stale(l: Caps) -> bool
    decreases l,
{
    match l {
        Caps::Nil => false,
        Caps::Cons(c, tl) => c.idp == IdpFact::Stale || s_caps_stale(*tl),
    }
}

pub open spec fn s_caps_hold(l: Caps, t: i64) -> bool
    decreases l,
{
    match l {
        Caps::Nil => false,
        Caps::Cons(c, tl) => s_cap_holds(c, t) || s_caps_hold(*tl, t),
    }
}

pub open spec fn s_revocs(l: Revocs, now: i64) -> Option<Refusal>
    decreases l,
{
    match l {
        Revocs::Nil => None,
        Revocs::Cons(r, tl) => if !r.well_formed {
            Some(Refusal::SourcesStale)
        } else if (if r.stated < r.received { r.received } else { r.stated }) <= now {
            Some(Refusal::Revoked)
        } else {
            s_revocs(*tl, now)
        },
    }
}

pub open spec fn s_disavs(l: Disavs, issued: i64, now: i64) -> Option<Refusal>
    decreases l,
{
    match l {
        Disavs::Nil => None,
        Disavs::Cons(d, tl) => if !d.well_formed {
            Some(Refusal::SourcesStale)
        } else if d.received <= now && (if d.all { issued <= d.received } else { d.names_this }) {
            Some(Refusal::ConsentDisavowed)
        } else {
            s_disavs(*tl, issued, now)
        },
    }
}

/// The checks of `ValidV2` in the Rust order, as a decision table over the facts.
pub open spec fn s_judge(f: RecordFacts) -> Option<Refusal> {
    if !f.person_matches {
        Some(Refusal::BindingMismatch)
    } else if f.principal == PrincipalFact::Stale {
        Some(Refusal::SourcesStale)
    } else if f.principal == PrincipalFact::Unknown {
        Some(Refusal::UnknownPerson)
    } else if f.principal == PrincipalFact::NotHuman {
        Some(Refusal::PrincipalNotHuman)
    } else if f.principal == PrincipalFact::Human(false) {
        Some(Refusal::BadSignature)
    } else if !f.bound {
        Some(Refusal::BindingMismatch)
    } else if f.manifest is Stale {
        Some(Refusal::SourcesStale)
    } else if f.inalienable_class || !f.at_will || (match f.manifest {
        ManifestFact::Present(m) => m.matching && m.waives,
        _ => false,
    }) {
        Some(Refusal::InalienableRight)
    } else {
        s_judge_terms(f)
    }
}

pub open spec fn s_judge_terms(f: RecordFacts) -> Option<Refusal> {
    if f.is_actor {
        Some(Refusal::PersonIsActor)
    } else if f.per_act_only && f.standing {
        Some(Refusal::StandingNotAllowed)
    } else if !s_term_ok(f) || f.issued > f.now {
        Some(Refusal::TermInvalid)
    } else if f.now < f.since {
        Some(Refusal::NotYetValid)
    } else if f.now >= f.upto {
        Some(Refusal::Expired)
    } else {
        match f.manifest {
            ManifestFact::Present(m) => s_judge_manifest(f, m),
            _ => Some(Refusal::ManifestMissing),
        }
    }
}

pub open spec fn s_judge_manifest(f: RecordFacts, m: ManifestFacts) -> Option<Refusal> {
    if !m.matching {
        Some(Refusal::ManifestMismatch)
    } else if m.requester == RequesterFact::Stale {
        Some(Refusal::SourcesStale)
    } else if m.requester == RequesterFact::Unknown || m.requester == RequesterFact::NotHuman {
        Some(Refusal::ManifestUnsigned)
    } else if (match m.requester {
        RequesterFact::Human(Some(_)) => true,
        _ => false,
    }) {
        match m.requester {
            RequesterFact::Human(e) => e,
            _ => None,
        }
    } else if !m.complete {
        Some(Refusal::DisclosureIncomplete)
    } else if !m.discloses_all {
        Some(Refusal::DisclosureOmitted)
    } else if (match m.render {
        RenderFact::Failed(_) => true,
        _ => false,
    }) {
        match m.render {
            RenderFact::Failed(e) => Some(e),
            _ => None,
        }
    } else if m.render == RenderFact::Digest(false) {
        Some(Refusal::RenderingMismatch)
    } else {
        s_judge_tail(f)
    }
}

pub open spec fn s_judge_tail(f: RecordFacts) -> Option<Refusal> {
    match f.caps {
        CapsFact::Stale => Some(Refusal::SourcesStale),
        CapsFact::Read(l) => if s_caps_stale(l) {
            Some(Refusal::SourcesStale)
        } else if !(s_caps_hold(l, f.issued) && s_caps_hold(l, f.now)) {
            Some(Refusal::NoCapacity)
        } else {
            s_judge_sources(f)
        },
    }
}

pub open spec fn s_judge_sources(f: RecordFacts) -> Option<Refusal> {
    if f.id is Some {
        f.id
    } else if f.fraud == FraudFact::Stale {
        Some(Refusal::SourcesStale)
    } else if f.fraud == FraudFact::Read(true) {
        Some(Refusal::FraudVoided)
    } else {
        match f.revocations {
            RevocsFact::Stale => Some(Refusal::SourcesStale),
            RevocsFact::Read(rl) => if s_revocs(rl, f.now) is Some {
                s_revocs(rl, f.now)
            } else {
                s_judge_uses(f)
            },
        }
    }
}

pub open spec fn s_judge_uses(f: RecordFacts) -> Option<Refusal> {
    if f.uses == UsesFact::Stale {
        Some(Refusal::SourcesStale)
    } else if (match f.uses {
        UsesFact::Read(u) => u >= f.max_uses,
        _ => false,
    }) {
        Some(Refusal::UsesExhausted)
    } else {
        match f.disavowals {
            DisavsFact::Stale => Some(Refusal::SourcesStale),
            DisavsFact::Read(dl) => s_disavs(dl, f.issued, f.now),
        }
    }
}

} // verus!
