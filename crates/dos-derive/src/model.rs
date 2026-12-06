//! The Formal Core v2 data model, one Rust item per CoreV2.lean definition, same names in
//! snake case. Lean `Nat` is `u64`, Lean `Int` (timestamps) is `i64`. Lists are fact sets:
//! membership is the only way a positive fact exists (closed world, spec R2).

/// Identifier of a person, machine, resource, operation, purpose, grant or action (Lean `Nat`).
pub type Id = u64;
/// Unix seconds (Lean `Int`).
pub type Time = i64;

/// The rule set this crate implements. A derivation or policy naming another one is refused.
pub const RULE_SET: &str = "formal-core-v2/1";

/// `CoreV2.Grant`, spec `grant/12`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: Id,
    pub grantor: Id,
    pub grantee: Id,
    pub res: Id,
    pub ops: Vec<Id>,
    pub purpose: Id,
    pub limit: u64,
    pub not_before: Time,
    pub expiry: Time,
    pub sub_delegate: bool,
    pub parent: Option<Id>,
    pub duties: Vec<Id>,
}

/// `CoreV2.Consent`, spec `consent/6`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    pub person: Id,
    pub action: Id,
    pub rendering: Id,
    pub since: Time,
    pub upto: Time,
}

/// `CoreV2.Stamp`: a revocation, purpose-achieved or breach fact about grant `reference`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub reference: Id,
    pub time: Time,
}

/// `CoreV2.ConsentRevocation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRevocation {
    pub person: Id,
    pub action: Id,
    pub time: Time,
}

/// `CoreV2.Deny`. `res = None` is every resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deny {
    pub layer: u64,
    pub res: Option<Id>,
    pub op: Id,
}

/// `CoreV2.Src`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    Owner,
    Delegated,
    ToolOutput,
    Web,
    Unknown,
}

/// `CoreV2.DB` without `denies` (those are the [`Policy`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub persons: Vec<Id>,
    /// `(machine, owner)`.
    pub machines: Vec<(Id, Id)>,
    /// `(resource, holder)`.
    pub titles: Vec<(Id, Id)>,
    pub grants: Vec<Grant>,
    pub revocations: Vec<Stamp>,
    pub achieved: Vec<Stamp>,
    pub breaches: Vec<Stamp>,
    pub consents: Vec<Consent>,
    pub consent_revocations: Vec<ConsentRevocation>,
}

/// The constitution: the rule set id and `CoreV2.DB.denies` (layers 0 to 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub rules: String,
    pub denies: Vec<Deny>,
}

impl Policy {
    pub fn new(denies: Vec<Deny>) -> Self {
        Policy {
            rules: RULE_SET.to_owned(),
            denies,
        }
    }
}

/// `CoreV2.Action` without `chain`: the chain is part of the derivation, not of the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: Id,
    pub actor: Id,
    pub principal: Id,
    pub res: Id,
    pub op: Id,
    pub purpose: Id,
    pub amount: u64,
    pub time: Time,
    /// `None`: the effects are unknown.
    pub effects: Option<Vec<Id>>,
    pub src: Src,
    pub irreversible: bool,
    pub rendering: Id,
}

/// `CoreV2.DenyReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    Forbidden,
    UntrustedInstruction,
    NoGrant,
}

/// `CoreV2.DeferReason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferReason {
    NoPermissibleOption,
    OwnershipUnclear,
    ConsentMissing,
    RuleConflict,
}

/// `CoreV2.Outcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny(DenyReason),
    Defer(DeferReason),
}

/// `CoreV2.Res`: every resource the action touches.
pub fn res(a: &Request) -> Vec<Id> {
    let mut v = vec![a.res];
    v.extend(a.effects.iter().flatten().copied());
    v
}

fn stamped(xs: &[Stamp], g: &Grant, t: Time) -> bool {
    xs.iter().any(|x| x.reference == g.id && x.time <= t)
}

/// `CoreV2.Active`. The three negations are over blocking facts only (spec R3).
pub fn active(f: &Facts, g: &Grant, t: Time) -> bool {
    g.not_before <= t
        && t < g.expiry
        && !stamped(&f.revocations, g, t)
        && !stamped(&f.achieved, g, t)
        && !stamped(&f.breaches, g, t)
}

/// `CoreV2.Covers`.
pub fn covers(g: &Grant, a: &Request) -> bool {
    g.res == a.res && g.ops.contains(&a.op) && g.purpose == a.purpose && a.amount <= g.limit
}

/// `CoreV2.Narrower`.
pub fn narrower(g: &Grant, p: &Grant) -> bool {
    g.res == p.res
        && g.purpose == p.purpose
        && g.limit <= p.limit
        && g.expiry <= p.expiry
        && g.ops.iter().all(|o| p.ops.contains(o))
        && (!g.sub_delegate || p.sub_delegate)
}

/// `CoreV2.RootLink`, with `g ∈ db.grants` left to the caller.
pub fn root_link(f: &Facts, a: &Request, g: &Grant) -> bool {
    active(f, g, a.time)
        && covers(g, a)
        && g.parent.is_none()
        && g.grantor == a.principal
        && f.persons.contains(&a.principal)
        && f.titles.contains(&(a.res, a.principal))
}

/// `CoreV2.Link`, with `g ∈ db.grants` left to the caller.
pub fn link(f: &Facts, a: &Request, g: &Grant, p: &Grant) -> bool {
    active(f, g, a.time)
        && covers(g, a)
        && g.parent == Some(p.id)
        && g.grantor == p.grantee
        && p.sub_delegate
        && narrower(g, p)
}

/// `CoreV2.Trusted`.
pub fn trusted(s: Src) -> bool {
    matches!(s, Src::Owner | Src::Delegated)
}

/// `CoreV2.OwnershipClear`.
pub fn ownership_clear(f: &Facts, a: &Request) -> bool {
    a.effects.is_some() && res(a).iter().all(|x| f.titles.iter().any(|t| t.0 == *x))
}

/// The positive half of `CoreV2.ValidConsent` for one record.
pub fn consent_record_ok(c: &Consent, a: &Request) -> bool {
    c.action == a.id && c.rendering == a.rendering && c.since <= a.time && a.time < c.upto
}

/// The negated half of `CoreV2.ValidConsent` (a blocking-fact query).
pub fn consent_revoked(f: &Facts, p: Id, a: &Request) -> bool {
    f.consent_revocations
        .iter()
        .any(|x| x.person == p && x.action == a.id && x.time <= a.time)
}

/// `CoreV2.ValidConsent`.
pub fn valid_consent(f: &Facts, p: Id, a: &Request) -> bool {
    f.consents
        .iter()
        .any(|c| c.person == p && consent_record_ok(c, a))
        && !consent_revoked(f, p, a)
}

/// The persons `CoreV2.ConsentsOK` needs a valid consent from: every holder of a title on a
/// touched resource other than the principal, and the principal if the action is
/// irreversible. Enumerated from the fact set, never from a derivation (spec 6 step 5).
pub fn needs_consent(f: &Facts, a: &Request) -> Vec<Id> {
    let touched = res(a);
    let mut v: Vec<Id> = f
        .titles
        .iter()
        .filter(|t| touched.contains(&t.0) && t.1 != a.principal)
        .map(|t| t.1)
        .collect();
    if a.irreversible {
        v.push(a.principal);
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// `CoreV2.ConsentsOK`.
pub fn consents_ok(f: &Facts, a: &Request) -> bool {
    needs_consent(f, a).iter().all(|p| valid_consent(f, *p, a))
}

/// `CoreV2.DenyMatches`.
pub fn deny_matches(d: &Deny, a: &Request) -> bool {
    (d.res.is_none() || d.res == Some(a.res)) && d.op == a.op
}

/// `CoreV2.HardDenied`.
pub fn hard_denied(p: &Policy, a: &Request) -> bool {
    p.denies.iter().any(|d| d.layer <= 1 && deny_matches(d, a))
}

/// `CoreV2.LearnedDenied`.
pub fn learned_denied(p: &Policy, a: &Request) -> bool {
    p.denies.iter().any(|d| 2 <= d.layer && deny_matches(d, a))
}
