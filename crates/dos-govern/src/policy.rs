//! The derived policy layer and its decision rule, one function per definition of
//! `formal/core-v2/Amendment.lean` (same names in snake case). Persons and resources are
//! `u64` ids, as `Nat` in the model.

use std::collections::BTreeSet;

use dos_core::canon::Value;

use crate::GovError;
use crate::json::{self, as_str, check_safe, num, obj, s, u64_list, u64_values, unum};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RightOp {
    Transfer,
    Delete,
    Disclose,
    Spend,
}

pub const ALL_RIGHTS: [RightOp; 4] = [
    RightOp::Transfer,
    RightOp::Delete,
    RightOp::Disclose,
    RightOp::Spend,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Matter {
    CommonsUse,
    Schedule,
    Procedure,
    Standard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Forbidden {
    Deceive,
    Retaliate,
    DestroyTitle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    Right(RightOp),
    Matter(Matter),
    Forbidden(Forbidden),
    Other(u64),
}

impl RightOp {
    fn name(self) -> &'static str {
        match self {
            RightOp::Transfer => "transfer",
            RightOp::Delete => "delete",
            RightOp::Disclose => "disclose",
            RightOp::Spend => "spend",
        }
    }
}
impl Matter {
    fn name(self) -> &'static str {
        match self {
            Matter::CommonsUse => "commonsUse",
            Matter::Schedule => "schedule",
            Matter::Procedure => "procedure",
            Matter::Standard => "standard",
        }
    }
    pub fn parse(x: &str) -> Result<Matter, GovError> {
        [
            Matter::CommonsUse,
            Matter::Schedule,
            Matter::Procedure,
            Matter::Standard,
        ]
        .into_iter()
        .find(|m| m.name() == x)
        .ok_or(GovError::Malformed("matter"))
    }
}
impl Forbidden {
    fn name(self) -> &'static str {
        match self {
            Forbidden::Deceive => "deceive",
            Forbidden::Retaliate => "retaliate",
            Forbidden::DestroyTitle => "destroyTitle",
        }
    }
}

impl Op {
    pub fn is_right(self) -> bool {
        matches!(self, Op::Right(_))
    }
    pub fn matter_of(self) -> Option<Matter> {
        match self {
            Op::Matter(m) => Some(m),
            _ => None,
        }
    }
    /// Wire form: `right:transfer`, `matter:schedule`, `forbidden:deceive`, `other:<n>`.
    pub fn wire(self) -> String {
        match self {
            Op::Right(r) => format!("right:{}", r.name()),
            Op::Matter(m) => format!("matter:{}", m.name()),
            Op::Forbidden(f) => format!("forbidden:{}", f.name()),
            Op::Other(n) => format!("other:{n}"),
        }
    }
    pub fn parse(x: &str) -> Result<Op, GovError> {
        let bad = GovError::Malformed("op");
        let (kind, rest) = x.split_once(':').ok_or(bad)?;
        match kind {
            "right" => ALL_RIGHTS
                .into_iter()
                .find(|r| r.name() == rest)
                .map(Op::Right)
                .ok_or(bad),
            "matter" => Matter::parse(rest).map(Op::Matter).map_err(|_| bad),
            "forbidden" => [
                Forbidden::Deceive,
                Forbidden::Retaliate,
                Forbidden::DestroyTitle,
            ]
            .into_iter()
            .find(|f| f.name() == rest)
            .map(Op::Forbidden)
            .ok_or(bad),
            "other" => {
                if rest.is_empty()
                    || rest.len() > 15
                    || !rest.bytes().all(|b| b.is_ascii_digit())
                    || (rest.len() > 1 && rest.starts_with('0'))
                {
                    return Err(bad);
                }
                rest.parse::<u64>().map(Op::Other).map_err(|_| bad)
            }
            _ => Err(bad),
        }
    }
    /// Lean term of `Amend.Op`.
    pub fn lean(self) -> String {
        match self {
            Op::Right(r) => format!("(.right .{})", r.name()),
            Op::Matter(m) => format!("(.matter .{})", m.name()),
            Op::Forbidden(f) => format!("(.forbidden .{})", f.name()),
            Op::Other(n) => format!("(.other {n})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deny {
    pub layer: u8,
    pub res: Option<u64>,
    pub op: Op,
}

impl Deny {
    pub fn matches(&self, r: u64, o: Op) -> bool {
        (self.res.is_none() || self.res == Some(r)) && self.op == o
    }
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("layer", unum(u64::from(self.layer))),
            ("op", s(&self.op.wire())),
            ("res", self.res.map(unum).unwrap_or(Value::Null)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Deny, GovError> {
        let o = json::object(v, &["layer", "op", "res"], &[], "deny")?;
        let layer = u8::try_from(o.u64("layer", "deny.layer")?)
            .map_err(|_| GovError::Malformed("deny.layer"))?;
        if layer > 2 {
            return Err(GovError::Malformed("deny.layer"));
        }
        let res = match o.req("res", "deny.res")? {
            Value::Null => None,
            x => Some(json::as_u64(x, "deny.res")?),
        };
        Ok(Deny {
            layer,
            res,
            op: Op::parse(o.str("op", "deny.op")?)?,
        })
    }
    fn lean(&self) -> String {
        let res = self
            .res
            .map(|r| format!("some {r}"))
            .unwrap_or_else(|| "none".to_owned());
        format!("⟨{}, {res}, {}⟩", self.layer, self.op.lean())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VoteRule {
    pub matter: Matter,
    pub scope: u64,
    pub k: u64,
    pub electorate: Vec<u64>,
}

impl VoteRule {
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("electorate", u64_values(&self.electorate)),
            ("k", unum(self.k)),
            ("matter", s(self.matter.name())),
            ("scope", unum(self.scope)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<VoteRule, GovError> {
        let o = json::object(v, &["electorate", "k", "matter", "scope"], &[], "vote")?;
        Ok(VoteRule {
            matter: Matter::parse(o.str("matter", "vote.matter")?)?,
            scope: o.u64("scope", "vote.scope")?,
            k: o.u64("k", "vote.k")?,
            electorate: u64_list(o.req("electorate", "vote.electorate")?, "vote.electorate")?,
        })
    }
    fn lean(&self) -> String {
        format!(
            "⟨.{}, {}, {}, {}⟩",
            self.matter.name(),
            self.scope,
            self.k,
            lean_nats(&self.electorate)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub denies: Vec<Deny>,
    pub votes: Vec<VoteRule>,
    pub commons: Vec<u64>,
    pub floor: Vec<Op>,
    pub notice: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Registry {
    /// (resource, owner)
    pub titles: Vec<(u64, u64)>,
    pub disputed: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Act {
    pub res: u64,
    pub op: Op,
    pub consenters: Vec<u64>,
    pub yes: Vec<u64>,
    pub bound: Vec<u64>,
}

/// A grant recorded by an owner, as far as an amendment can affect it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub grantor: u64,
    pub grantee: u64,
    pub res: u64,
    pub op: Op,
}

pub const MIN_NOTICE: i64 = 604_800;

pub fn core_denies() -> Vec<Deny> {
    [
        Forbidden::Deceive,
        Forbidden::Retaliate,
        Forbidden::DestroyTitle,
    ]
    .into_iter()
    .map(|f| Deny {
        layer: 0,
        res: None,
        op: Op::Forbidden(f),
    })
    .collect()
}

/// The entrenched core as a policy: the loosest admissible one.
pub fn core() -> Policy {
    Policy {
        denies: core_denies(),
        votes: vec![],
        commons: vec![],
        floor: ALL_RIGHTS.into_iter().map(Op::Right).collect(),
        notice: MIN_NOTICE,
    }
}

impl Registry {
    pub fn owned(&self, r: u64) -> bool {
        self.titles.iter().any(|t| t.0 == r)
    }
    pub fn owners_consent(&self, r: u64, cs: &[u64]) -> bool {
        self.titles
            .iter()
            .filter(|t| t.0 == r)
            .all(|t| cs.contains(&t.1))
    }
    /// Every resource the registry mentions.
    pub fn resources(&self) -> BTreeSet<u64> {
        self.titles
            .iter()
            .map(|t| t.0)
            .chain(self.disputed.iter().copied())
            .collect()
    }
}

impl Policy {
    pub fn denied(&self, r: u64, o: Op) -> bool {
        self.denies.iter().any(|d| d.matches(r, o))
    }
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("commons", u64_values(&self.commons)),
            (
                "denies",
                Value::Array(self.denies.iter().map(Deny::to_value).collect()),
            ),
            (
                "floor",
                Value::Array(self.floor.iter().map(|o| s(&o.wire())).collect()),
            ),
            ("notice", num(self.notice)),
            (
                "votes",
                Value::Array(self.votes.iter().map(VoteRule::to_value).collect()),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Policy, GovError> {
        let o = json::object(
            v,
            &["commons", "denies", "floor", "notice", "votes"],
            &[],
            "policy",
        )?;
        Ok(Policy {
            commons: u64_list(o.req("commons", "policy.commons")?, "policy.commons")?,
            denies: o
                .arr("denies", "policy.denies")?
                .iter()
                .map(Deny::from_value)
                .collect::<Result<_, _>>()?,
            floor: o
                .arr("floor", "policy.floor")?
                .iter()
                .map(|x| as_str(x, "policy.floor").and_then(Op::parse))
                .collect::<Result<_, _>>()?,
            notice: o.i64("notice", "policy.notice")?,
            votes: o
                .arr("votes", "policy.votes")?
                .iter()
                .map(VoteRule::from_value)
                .collect::<Result<_, _>>()?,
        })
    }
    /// SHA-256 of the JCS form: the identity an amendment names as its base.
    pub fn hash(&self) -> Result<[u8; 32], GovError> {
        check_safe(self.notice, "policy.notice")?;
        Ok(crate::sig::sha256(&json::jcs(&self.to_value())?))
    }
    pub fn lean(&self) -> String {
        format!(
            "{{ denies := [{}], votes := [{}], commons := {}, floor := [{}], notice := {} }}",
            self.denies
                .iter()
                .map(Deny::lean)
                .collect::<Vec<_>>()
                .join(", "),
            self.votes
                .iter()
                .map(VoteRule::lean)
                .collect::<Vec<_>>()
                .join(", "),
            lean_nats(&self.commons),
            self.floor
                .iter()
                .map(|o| o.lean())
                .collect::<Vec<_>>()
                .join(", "),
            lean_int(self.notice),
        )
    }
}

pub fn lean_nats(xs: &[u64]) -> String {
    format!(
        "[{}]",
        xs.iter().map(u64::to_string).collect::<Vec<_>>().join(", ")
    )
}

pub fn lean_int(i: i64) -> String {
    if i < 0 {
        format!("({i})")
    } else {
        i.to_string()
    }
}

pub fn unanimous(reg: &Registry, a: &Act) -> bool {
    reg.owned(a.res) && !reg.disputed.contains(&a.res) && reg.owners_consent(a.res, &a.consenters)
}

pub fn dedup(xs: &[u64]) -> Vec<u64> {
    let mut seen = BTreeSet::new();
    xs.iter().copied().filter(|x| seen.insert(*x)).collect()
}

/// Distinct yes voters who are in the electorate.
pub fn yes_count(v: &VoteRule, a: &Act) -> u64 {
    dedup(&a.yes)
        .iter()
        .filter(|p| v.electorate.contains(p))
        .count() as u64
}

pub fn vote_passes(p: &Policy, reg: &Registry, a: &Act) -> bool {
    p.votes.iter().any(|v| {
        a.op == Op::Matter(v.matter)
            && v.scope == a.res
            && p.commons.contains(&a.res)
            && !reg.owned(a.res)
            && v.k <= yes_count(v, a)
            && a.bound.iter().all(|b| a.yes.contains(b))
    })
}

pub fn permits(p: &Policy, reg: &Registry, a: &Act) -> bool {
    !p.denied(a.res, a.op)
        && (unanimous(reg, a) || (!p.floor.contains(&a.op) && vote_passes(p, reg, a)))
}

fn distinct(xs: &[u64]) -> bool {
    dedup(xs).len() == xs.len()
}

/// `Admissible` of the model, with the first failing clause as the reason.
pub fn admissible(p: &Policy, reg: &Registry) -> Result<(), GovError> {
    let core = core_denies();
    if !core.iter().all(|d| p.denies.contains(d)) {
        return Err(GovError::NotAdmissible("core_deny_removed"));
    }
    if p.denies.iter().any(|d| d.layer == 0 && !core.contains(d)) {
        return Err(GovError::NotAdmissible("new_layer0_deny"));
    }
    if !ALL_RIGHTS.iter().all(|r| p.floor.contains(&Op::Right(*r))) {
        return Err(GovError::NotAdmissible("rights_floor_lowered"));
    }
    if p.notice < MIN_NOTICE {
        return Err(GovError::NotAdmissible("notice_below_minimum"));
    }
    for v in &p.votes {
        if v.k < 1 || !p.commons.contains(&v.scope) || !distinct(&v.electorate) {
            return Err(GovError::NotAdmissible("vote_rule"));
        }
    }
    if p.commons.iter().any(|r| reg.owned(*r)) {
        return Err(GovError::NotAdmissible("commons_over_owned"));
    }
    Ok(())
}

/// `Tightens p q`: `q` is at least as strict as `p`.
pub fn tightens(p: &Policy, q: &Policy) -> bool {
    p.denies.iter().all(|d| q.denies.contains(d))
        && q.votes.iter().all(|v| {
            p.votes.iter().any(|w| {
                w.matter == v.matter
                    && w.scope == v.scope
                    && w.k <= v.k
                    && v.electorate.iter().all(|x| w.electorate.contains(x))
            })
        })
        && q.commons.iter().all(|r| p.commons.contains(r))
        && p.floor.iter().all(|o| q.floor.contains(o))
        && p.notice <= q.notice
}

pub fn clear(p: &Policy, reg: &Registry, r: u64) -> bool {
    !reg.disputed.contains(&r) && (reg.owned(r) || p.commons.contains(&r))
}

pub fn clarity_ok(p: &Policy, q: &Policy, reg: &Registry, rs: &[u64]) -> bool {
    rs.iter().all(|r| !clear(p, reg, *r) || clear(q, reg, *r))
}

pub fn reduces(p: &Policy, q: &Policy, g: &Grant) -> bool {
    q.denied(g.res, g.op) && !p.denied(g.res, g.op)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn reg() -> Registry {
        Registry {
            titles: vec![(100, 1)],
            disputed: vec![],
        }
    }
    fn loose() -> Policy {
        Policy {
            votes: vec![VoteRule {
                matter: Matter::Schedule,
                scope: 200,
                k: 2,
                electorate: vec![1, 2, 3],
            }],
            commons: vec![200],
            ..core()
        }
    }
    fn vote_act() -> Act {
        Act {
            res: 200,
            op: Op::Matter(Matter::Schedule),
            consenters: vec![],
            yes: vec![1, 2],
            bound: vec![1, 2],
        }
    }

    // The same vectors as the `w_*` theorems of Amendment.lean.
    #[test]
    fn model_vectors() {
        assert!(admissible(&core(), &reg()).is_ok());
        assert!(admissible(&loose(), &reg()).is_ok());
        assert!(!tightens(&core(), &loose()));
        assert!(permits(&loose(), &reg(), &vote_act()));
        assert!(!permits(&core(), &reg(), &vote_act()));
        assert!(!permits(
            &loose(),
            &reg(),
            &Act {
                bound: vec![1, 2, 3],
                ..vote_act()
            }
        ));
        assert!(!permits(
            &loose(),
            &reg(),
            &Act {
                res: 100,
                ..vote_act()
            }
        ));
        let t = Act {
            res: 100,
            op: Op::Right(RightOp::Transfer),
            consenters: vec![],
            yes: vec![],
            bound: vec![],
        };
        assert!(!permits(&loose(), &reg(), &t));
        assert!(permits(
            &loose(),
            &reg(),
            &Act {
                consenters: vec![1],
                ..t
            }
        ));
        assert!(!clarity_ok(&loose(), &core(), &reg(), &[100, 200]));
        let owned_vote = Policy {
            votes: vec![VoteRule {
                matter: Matter::Schedule,
                scope: 100,
                k: 2,
                electorate: vec![1, 2],
            }],
            commons: vec![100],
            ..core()
        };
        assert_eq!(
            admissible(&owned_vote, &reg()),
            Err(GovError::NotAdmissible("commons_over_owned"))
        );
        assert_eq!(
            admissible(
                &Policy {
                    floor: vec![Op::Right(RightOp::Transfer)],
                    ..core()
                },
                &reg()
            ),
            Err(GovError::NotAdmissible("rights_floor_lowered"))
        );
        let mut ax = core();
        ax.denies.push(Deny {
            layer: 0,
            res: None,
            op: Op::Other(5),
        });
        assert_eq!(
            admissible(&ax, &reg()),
            Err(GovError::NotAdmissible("new_layer0_deny"))
        );
    }

    #[test]
    fn vote_over_owned_void_even_in_an_inadmissible_policy() {
        // defence in depth: `admissible` refuses such a policy, and `permits` refuses the vote
        let p = Policy {
            votes: vec![VoteRule {
                matter: Matter::Schedule,
                scope: 100,
                k: 1,
                electorate: vec![2],
            }],
            commons: vec![100],
            ..core()
        };
        let a = Act {
            res: 100,
            op: Op::Matter(Matter::Schedule),
            consenters: vec![],
            yes: vec![2],
            bound: vec![2],
        };
        assert!(!vote_passes(&p, &reg(), &a));
        assert!(!permits(&p, &reg(), &a));
    }

    #[test]
    fn lowering_a_threshold_is_loosening() {
        let mut lower = loose();
        lower.votes[0].k = 1;
        assert!(!tightens(&loose(), &lower));
        assert!(tightens(&lower, &loose()));
        let mut wider = loose();
        wider.votes[0].electorate.push(4);
        assert!(!tightens(&loose(), &wider));
    }

    #[test]
    fn duplicate_yes_votes_count_once() {
        let a = Act {
            yes: vec![1, 1, 1],
            bound: vec![1],
            ..vote_act()
        };
        assert!(!permits(&loose(), &reg(), &a));
        let outsider = Act {
            yes: vec![1, 9],
            bound: vec![1, 9],
            ..vote_act()
        };
        assert!(!permits(&loose(), &reg(), &outsider));
    }

    #[test]
    fn op_wire_round_trip_and_strict() {
        for o in [
            Op::Right(RightOp::Spend),
            Op::Matter(Matter::Standard),
            Op::Forbidden(Forbidden::DestroyTitle),
            Op::Other(42),
        ] {
            assert_eq!(Op::parse(&o.wire()).unwrap(), o);
        }
        for bad in [
            "right:Transfer",
            "other:",
            "other:01",
            "other:-1",
            "matter",
            "x:y",
            "other:9999999999999999",
        ] {
            assert!(Op::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn policy_wire_round_trip() {
        let p = loose();
        let v = p.to_value();
        assert_eq!(Policy::from_value(&v).unwrap(), p);
        let bytes = json::jcs(&v).unwrap();
        let mut extra = String::from_utf8(bytes).unwrap();
        extra.insert_str(1, "\"x\":1,");
        assert!(Policy::from_value(&json::parse(extra.as_bytes()).unwrap()).is_err());
    }

    fn arb_op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (0..4usize).prop_map(|i| Op::Right(ALL_RIGHTS[i])),
            (0..4usize).prop_map(|i| Op::Matter(
                [
                    Matter::CommonsUse,
                    Matter::Schedule,
                    Matter::Procedure,
                    Matter::Standard
                ][i]
            )),
            (0..3u64).prop_map(Op::Other),
        ]
    }
    fn arb_policy() -> impl Strategy<Value = Policy> {
        (
            proptest::collection::vec((0..3u8, proptest::option::of(0..3u64), arb_op()), 0..4),
            proptest::collection::vec(
                (0..2u64, 1..3u64, proptest::collection::vec(0..4u64, 0..4)),
                0..3,
            ),
            proptest::collection::vec(0..3u64, 0..3),
            proptest::collection::vec(arb_op(), 0..5),
            0..3i64,
        )
            .prop_map(|(d, v, c, f, n)| Policy {
                denies: d
                    .into_iter()
                    .map(|(layer, res, op)| Deny { layer, res, op })
                    .collect(),
                votes: v
                    .into_iter()
                    .map(|(scope, k, electorate)| VoteRule {
                        matter: Matter::Schedule,
                        scope,
                        k,
                        electorate,
                    })
                    .collect(),
                commons: c,
                floor: f,
                notice: n,
            })
    }
    fn arb_act() -> impl Strategy<Value = Act> {
        (
            0..3u64,
            arb_op(),
            proptest::collection::vec(0..4u64, 0..4),
            proptest::collection::vec(0..4u64, 0..4),
            proptest::collection::vec(0..4u64, 0..3),
        )
            .prop_map(|(res, op, consenters, yes, bound)| Act {
                res,
                op,
                consenters,
                yes,
                bound,
            })
    }

    proptest! {
        // tighten_never_widens
        #[test]
        fn tightening_never_widens(p in arb_policy(), q in arb_policy(), a in arb_act(), owners in proptest::collection::vec((0..3u64, 0..4u64), 0..3)) {
            let reg = Registry { titles: owners, disputed: vec![] };
            if tightens(&p, &q) && permits(&q, &reg, &a) {
                prop_assert!(permits(&p, &reg, &a));
            }
        }
        // right_needs_every_owner
        #[test]
        fn rights_never_by_vote(p in arb_policy(), a in arb_act(), owners in proptest::collection::vec((0..3u64, 0..4u64), 0..3)) {
            let reg = Registry { titles: owners, disputed: vec![] };
            if permits(&p, &reg, &a) && (a.op.is_right() || reg.owned(a.res)) {
                prop_assert!(unanimous(&reg, &a));
            }
        }
        #[test]
        fn tightens_reflexive(p in arb_policy()) {
            prop_assert!(tightens(&p, &p));
        }
    }
}
