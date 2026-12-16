//! Amendment bundles to the derived policy layer (decision E42, design/amendment.md).
//!
//! An envelope holds the bundle (the signed body) and three signature lists: proposers (a
//! plural issuer set, k of n), the owners of vested grants the amendment reduces (each
//! listed in the bundle's `vested_signers`), and witness runners (k of n) who attest that
//! Lean checked the generated witness source. `verify` refuses unless every rule of the
//! model's `ValidAmendment` holds and the witness and non-vacuity checks pass.

use std::collections::{BTreeMap, BTreeSet};

use dos_core::canon::Value;
use dos_core::sign::{hex_decode_array, hex_encode};

use crate::GovError;
use crate::issuers::{IssuerSet, KeySig};
use crate::json::{self, as_str, as_u64, check_safe, num, obj, s, u64_list, u64_values, unum};
use crate::policy::{self, Act, Deny, Grant, Op, Policy, Registry, VoteRule};
use crate::sig::{GovDomain, PublicKey, sha256, sha256_hex};
use crate::witness;

pub const FORMAT: &str = "dos-amendment/v1";
pub const MAX_CHANGES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    AddDeny(Deny),
    RemoveDeny(Deny),
    AddVote(VoteRule),
    RemoveVote(VoteRule),
    AddCommons(u64),
    RemoveCommons(u64),
    AddFloor(Op),
    RemoveFloor(Op),
    SetNotice(i64),
}

impl Change {
    pub fn to_value(&self) -> Value {
        match self {
            Change::AddDeny(d) => obj(vec![("deny", d.to_value()), ("kind", s("add_deny"))]),
            Change::RemoveDeny(d) => obj(vec![("deny", d.to_value()), ("kind", s("remove_deny"))]),
            Change::AddVote(v) => obj(vec![("kind", s("add_vote")), ("vote", v.to_value())]),
            Change::RemoveVote(v) => obj(vec![("kind", s("remove_vote")), ("vote", v.to_value())]),
            Change::AddCommons(r) => obj(vec![("kind", s("add_commons")), ("res", unum(*r))]),
            Change::RemoveCommons(r) => obj(vec![("kind", s("remove_commons")), ("res", unum(*r))]),
            Change::AddFloor(o) => obj(vec![("kind", s("add_floor")), ("op", s(&o.wire()))]),
            Change::RemoveFloor(o) => obj(vec![("kind", s("remove_floor")), ("op", s(&o.wire()))]),
            Change::SetNotice(n) => obj(vec![("kind", s("set_notice")), ("notice", num(*n))]),
        }
    }

    /// The change kinds are closed: anything else is refused, so no amendment can carry a
    /// new kind of rule (a new axiom) in.
    pub fn from_value(v: &Value) -> Result<Change, GovError> {
        let Value::Object(f) = v else {
            return Err(GovError::Malformed("change"));
        };
        let kind = f
            .iter()
            .find(|(k, _)| k == "kind")
            .map(|(_, v)| v)
            .ok_or(GovError::Malformed("change.kind"))?;
        let kind = as_str(kind, "change.kind")?;
        let field = match kind {
            "add_deny" | "remove_deny" => "deny",
            "add_vote" | "remove_vote" => "vote",
            "add_commons" | "remove_commons" => "res",
            "add_floor" | "remove_floor" => "op",
            "set_notice" => "notice",
            _ => return Err(GovError::Malformed("change.kind")),
        };
        let o = json::object(v, &["kind", field], &[], "change")?;
        let x = o.req(field, "change")?;
        Ok(match kind {
            "add_deny" => Change::AddDeny(Deny::from_value(x)?),
            "remove_deny" => Change::RemoveDeny(Deny::from_value(x)?),
            "add_vote" => Change::AddVote(VoteRule::from_value(x)?),
            "remove_vote" => Change::RemoveVote(VoteRule::from_value(x)?),
            "add_commons" => Change::AddCommons(as_u64(x, "change.res")?),
            "remove_commons" => Change::RemoveCommons(as_u64(x, "change.res")?),
            "add_floor" => Change::AddFloor(Op::parse(as_str(x, "change.op")?)?),
            "remove_floor" => Change::RemoveFloor(Op::parse(as_str(x, "change.op")?)?),
            _ => Change::SetNotice(json::as_i64(x, "change.notice")?),
        })
    }
}

/// Apply the changes in order. Adding what is there or removing what is not is refused.
pub fn apply(base: &Policy, changes: &[Change]) -> Result<Policy, GovError> {
    fn add<T: PartialEq>(v: &mut Vec<T>, x: T) -> Result<(), GovError> {
        if v.contains(&x) {
            return Err(GovError::ChangeNotApplicable);
        }
        v.push(x);
        Ok(())
    }
    fn remove<T: PartialEq>(v: &mut Vec<T>, x: &T) -> Result<(), GovError> {
        let before = v.len();
        v.retain(|y| y != x);
        if v.len() + 1 != before {
            return Err(GovError::ChangeNotApplicable);
        }
        Ok(())
    }
    let mut p = base.clone();
    for c in changes {
        match c {
            Change::AddDeny(d) => add(&mut p.denies, *d)?,
            Change::RemoveDeny(d) => remove(&mut p.denies, d)?,
            Change::AddVote(v) => add(&mut p.votes, v.clone())?,
            Change::RemoveVote(v) => remove(&mut p.votes, v)?,
            Change::AddCommons(r) => add(&mut p.commons, *r)?,
            Change::RemoveCommons(r) => remove(&mut p.commons, r)?,
            Change::AddFloor(o) => add(&mut p.floor, *o)?,
            Change::RemoveFloor(o) => remove(&mut p.floor, o)?,
            Change::SetNotice(n) => {
                if *n == p.notice {
                    return Err(GovError::ChangeNotApplicable);
                }
                p.notice = check_safe(*n, "notice")?;
            }
        }
    }
    Ok(p)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub constitution: [u8; 32],
    pub base: [u8; 32],
    pub base_version: u64,
    pub version: u64,
    pub proposal: String,
    pub proposed_at: i64,
    pub not_before: i64,
    pub changes: Vec<Change>,
    pub vested_signers: Vec<u64>,
    pub nonvacuity: Act,
    pub witness_model: String,
    pub witness_source: String,
}

fn act_value(a: &Act) -> Value {
    obj(vec![
        ("bound", u64_values(&a.bound)),
        ("consenters", u64_values(&a.consenters)),
        ("op", s(&a.op.wire())),
        ("res", unum(a.res)),
        ("yes", u64_values(&a.yes)),
    ])
}

fn act_from(v: &Value) -> Result<Act, GovError> {
    let o = json::object(v, &["bound", "consenters", "op", "res", "yes"], &[], "act")?;
    Ok(Act {
        bound: u64_list(o.req("bound", "act")?, "act.bound")?,
        consenters: u64_list(o.req("consenters", "act")?, "act.consenters")?,
        op: Op::parse(o.str("op", "act.op")?)?,
        res: o.u64("res", "act.res")?,
        yes: u64_list(o.req("yes", "act")?, "act.yes")?,
    })
}

impl Bundle {
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("base", s(&hex_encode(&self.base))),
            ("base_version", unum(self.base_version)),
            (
                "changes",
                Value::Array(self.changes.iter().map(Change::to_value).collect()),
            ),
            ("constitution", s(&hex_encode(&self.constitution))),
            ("format", s(FORMAT)),
            ("nonvacuity", act_value(&self.nonvacuity)),
            ("not_before", num(self.not_before)),
            ("proposal", s(&self.proposal)),
            ("proposed_at", num(self.proposed_at)),
            ("version", unum(self.version)),
            ("vested_signers", u64_values(&self.vested_signers)),
            (
                "witness",
                obj(vec![
                    ("model", s(&self.witness_model)),
                    ("source", s(&self.witness_source)),
                ]),
            ),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Bundle, GovError> {
        let o = json::object(
            v,
            &[
                "base",
                "base_version",
                "changes",
                "constitution",
                "format",
                "nonvacuity",
                "not_before",
                "proposal",
                "proposed_at",
                "version",
                "vested_signers",
                "witness",
            ],
            &[],
            "bundle",
        )?;
        if o.str("format", "bundle.format")? != FORMAT {
            return Err(GovError::WrongFormat);
        }
        let proposal = o.str("proposal", "bundle.proposal")?;
        if proposal.is_empty() || proposal.len() > 128 {
            return Err(GovError::Malformed("bundle.proposal"));
        }
        let changes = o.arr("changes", "bundle.changes")?;
        if changes.is_empty() || changes.len() > MAX_CHANGES {
            return Err(GovError::Malformed("bundle.changes"));
        }
        let w = json::object(
            o.req("witness", "bundle.witness")?,
            &["model", "source"],
            &[],
            "bundle.witness",
        )?;
        let hex64 = |x: &str| -> Result<String, GovError> {
            hex_decode_array::<32>(x).map_err(|_| GovError::Malformed("bundle.witness"))?;
            Ok(x.to_owned())
        };
        Ok(Bundle {
            constitution: o.hex32("constitution", "bundle.constitution")?,
            base: o.hex32("base", "bundle.base")?,
            base_version: o.u64("base_version", "bundle.base_version")?,
            version: o.u64("version", "bundle.version")?,
            proposal: proposal.to_owned(),
            proposed_at: o.i64("proposed_at", "bundle.proposed_at")?,
            not_before: o.i64("not_before", "bundle.not_before")?,
            changes: changes
                .iter()
                .map(Change::from_value)
                .collect::<Result<_, _>>()?,
            vested_signers: u64_list(o.req("vested_signers", "bundle")?, "bundle.vested_signers")?,
            nonvacuity: act_from(o.req("nonvacuity", "bundle")?)?,
            witness_model: hex64(w.str("model", "bundle.witness")?)?,
            witness_source: hex64(w.str("source", "bundle.witness")?)?,
        })
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, GovError> {
        json::jcs(&self.to_value())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerSig {
    pub person: u64,
    pub sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessSig {
    pub key: PublicKey,
    pub sig: [u8; 64],
    pub axioms: Vec<String>,
    pub lean: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub bundle: Bundle,
    pub proposers: Vec<KeySig>,
    pub owners: Vec<OwnerSig>,
    pub witnesses: Vec<WitnessSig>,
}

fn sig64(o: &json::Obj<'_>, what: &'static str) -> Result<[u8; 64], GovError> {
    hex_decode_array::<64>(o.str("sig", what)?).map_err(|_| GovError::Malformed(what))
}

impl Envelope {
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("bundle", self.bundle.to_value()),
            (
                "owners",
                Value::Array(
                    self.owners
                        .iter()
                        .map(|o| {
                            obj(vec![
                                ("person", unum(o.person)),
                                ("sig", s(&hex_encode(&o.sig))),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "proposers",
                Value::Array(
                    self.proposers
                        .iter()
                        .map(|p| {
                            obj(vec![
                                ("key", s(&p.key.to_hex())),
                                ("sig", s(&hex_encode(&p.sig))),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "witnesses",
                Value::Array(
                    self.witnesses
                        .iter()
                        .map(|w| {
                            obj(vec![
                                (
                                    "axioms",
                                    Value::Array(w.axioms.iter().map(|a| s(a)).collect()),
                                ),
                                ("key", s(&w.key.to_hex())),
                                ("lean", s(&w.lean)),
                                ("sig", s(&hex_encode(&w.sig))),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(bytes: &[u8]) -> Result<Envelope, GovError> {
        let v = json::parse(bytes)?;
        let o = json::object(
            &v,
            &["bundle", "owners", "proposers", "witnesses"],
            &[],
            "envelope",
        )?;
        let proposers = o
            .arr("proposers", "envelope.proposers")?
            .iter()
            .map(|p| {
                let p = json::object(p, &["key", "sig"], &[], "proposer")?;
                Ok(KeySig {
                    key: PublicKey::from_hex(p.str("key", "proposer")?)?,
                    sig: sig64(&p, "proposer")?,
                })
            })
            .collect::<Result<_, GovError>>()?;
        let owners = o
            .arr("owners", "envelope.owners")?
            .iter()
            .map(|p| {
                let p = json::object(p, &["person", "sig"], &[], "owner")?;
                Ok(OwnerSig {
                    person: p.u64("person", "owner")?,
                    sig: sig64(&p, "owner")?,
                })
            })
            .collect::<Result<_, GovError>>()?;
        let witnesses = o
            .arr("witnesses", "envelope.witnesses")?
            .iter()
            .map(|p| {
                let p = json::object(p, &["axioms", "key", "lean", "sig"], &[], "witness")?;
                Ok(WitnessSig {
                    key: PublicKey::from_hex(p.str("key", "witness")?)?,
                    sig: sig64(&p, "witness")?,
                    axioms: p
                        .arr("axioms", "witness")?
                        .iter()
                        .map(|a| as_str(a, "witness.axioms").map(str::to_owned))
                        .collect::<Result<_, _>>()?,
                    lean: p.str("lean", "witness")?.to_owned(),
                })
            })
            .collect::<Result<_, GovError>>()?;
        Ok(Envelope {
            bundle: Bundle::from_value(o.req("bundle", "envelope")?)?,
            proposers,
            owners,
            witnesses,
        })
    }

    pub fn to_json(&self) -> Result<Vec<u8>, GovError> {
        json::jcs(&self.to_value())
    }
}

/// The instance state an amendment is verified against.
pub struct Context<'a> {
    pub constitution: [u8; 32],
    pub current: &'a Policy,
    pub current_version: u64,
    pub registry: &'a Registry,
    pub grants: &'a [Grant],
    /// Person id to key, for the signatures of vested-grant owners.
    pub persons: &'a BTreeMap<u64, PublicKey>,
    pub proposers: &'a IssuerSet,
    pub witnesses: &'a IssuerSet,
    /// When this instance first published the bundle (its notice log). The notice period
    /// runs from the later of this and `proposed_at`, so a backdated bundle gains nothing.
    pub first_seen: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Tightening,
    Loosening,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub next: Policy,
    pub version: u64,
    pub class: Class,
    pub effective_at: i64,
    pub policy_hash: [u8; 32],
    pub bundle_hash: [u8; 32],
}

impl Verified {
    /// The policy in force at `now` (`PolicyAt` of the model).
    pub fn in_force(&self, now: i64) -> bool {
        now >= self.effective_at
    }
}

/// Resources whose clarity the amendment must not regress: every resource of the registry
/// and every commons of either policy.
pub fn resources(reg: &Registry, base: &Policy, next: &Policy) -> Vec<u64> {
    let mut rs: BTreeSet<u64> = reg.resources();
    rs.extend(base.commons.iter().copied());
    rs.extend(next.commons.iter().copied());
    rs.into_iter().collect()
}

/// Recompute the witness source of a bundle against an instance state.
pub fn witness_source(b: &Bundle, ctx: &Context<'_>, next: &Policy, tightening: bool) -> String {
    let rs = resources(ctx.registry, ctx.current, next);
    witness::source(&witness::Instance {
        base: ctx.current,
        next,
        proposed_at: b.proposed_at,
        not_before: b.not_before,
        signers: &b.vested_signers,
        registry: ctx.registry,
        grants: ctx.grants,
        resources: &rs,
        act: &b.nonvacuity,
        tightening,
    })
}

/// Every check, in order; the first failure is the answer.
pub fn verify(env: &Envelope, ctx: &Context<'_>) -> Result<Verified, GovError> {
    let b = &env.bundle;
    if b.constitution != ctx.constitution {
        return Err(GovError::ConstitutionMismatch);
    }
    if b.base != ctx.current.hash()? {
        return Err(GovError::BaseMismatch);
    }
    if ctx.current_version.checked_add(1) != Some(b.version)
        || b.base_version != ctx.current_version
    {
        return Err(GovError::VersionNotNext);
    }
    check_safe(b.proposed_at, "proposed_at")?;
    check_safe(b.not_before, "not_before")?;
    if b.not_before < b.proposed_at {
        return Err(GovError::Malformed("not_before"));
    }
    let body = b.signing_bytes()?;
    ctx.proposers
        .require(GovDomain::Amendment, &body, &env.proposers)?;

    // every declared vested signer must have signed; nobody else counts
    let mut signers = BTreeSet::new();
    for p in &b.vested_signers {
        let key = ctx.persons.get(p).ok_or(GovError::BadSignature)?;
        let ok = env
            .owners
            .iter()
            .any(|o| o.person == *p && key.verify(GovDomain::Amendment, &body, &o.sig).is_ok());
        if !ok {
            return Err(GovError::BadSignature);
        }
        signers.insert(*p);
    }

    let next = apply(ctx.current, &b.changes)?;
    policy::admissible(&next, ctx.registry)?;

    let tightening = policy::tightens(ctx.current, &next);
    let notice_start = b.proposed_at.max(ctx.first_seen);
    // A tightening may take effect at once (`not_before = proposed_at`); a loosening only
    // after the notice period of the policy it replaces, counted from the public notice.
    let effective_at = if tightening {
        b.not_before
    } else {
        let earliest = notice_start
            .checked_add(ctx.current.notice)
            .ok_or(GovError::NoticeTooShort)?;
        if b.not_before < earliest {
            return Err(GovError::NoticeTooShort);
        }
        b.not_before
    };

    for g in ctx.grants {
        if policy::reduces(ctx.current, &next, g) && !signers.contains(&g.grantor) {
            return Err(GovError::VestedGrantReduced);
        }
    }

    let rs = resources(ctx.registry, ctx.current, &next);
    if !policy::clarity_ok(ctx.current, &next, ctx.registry, &rs) {
        return Err(GovError::ClarityRegression);
    }

    if !policy::permits(&next, ctx.registry, &b.nonvacuity) {
        return Err(GovError::NonVacuityFailed);
    }

    let model = witness::model_hash();
    if b.witness_model != model {
        return Err(GovError::WitnessModelMismatch);
    }
    let src = witness_source(b, ctx, &next, tightening);
    if b.witness_source != sha256_hex(src.as_bytes()) {
        return Err(GovError::WitnessSourceMismatch);
    }
    let mut attested = BTreeSet::new();
    for w in &env.witnesses {
        if !ctx.witnesses.contains(&w.key) {
            continue;
        }
        if w.axioms
            .iter()
            .any(|a| !witness::AXIOM_CEILING.contains(&a.as_str()))
        {
            return Err(GovError::WitnessAxioms);
        }
        let payload =
            witness::attestation_payload(&b.witness_model, &b.witness_source, &w.axioms, &w.lean)?;
        if w.key.verify(GovDomain::Witness, &payload, &w.sig).is_ok() {
            attested.insert(w.key);
        }
    }
    if attested.len() < ctx.witnesses.threshold() {
        return Err(GovError::NotEnoughSigners);
    }

    Ok(Verified {
        policy_hash: next.hash()?,
        next,
        version: b.version,
        class: if tightening {
            Class::Tightening
        } else {
            Class::Loosening
        },
        effective_at,
        bundle_hash: sha256(&body),
    })
}
