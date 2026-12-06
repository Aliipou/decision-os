//! Property tests over random policies, fact sets and requests.
//!
//! 1. Every derivation the reference evaluator emits is accepted, with its own verdict.
//! 2. Every single mutation of it (drop a step, swap a fact, change the conclusion, rename a
//!    rule, drop/redirect/duplicate a premise, reorder steps, change the rule set) is refused,
//!    or yields a sound verdict: ALLOW only if the reference says ALLOW, and any verdict other
//!    than `DENY(no_grant)` (which needs no proof: refusing is safe) equal to the reference.
//! 3. Random derivations (not from the evaluator) obey the same soundness condition.

use dos_derive::model::{Consent, ConsentRevocation, Deny, Grant, Src, Stamp};
use dos_derive::{
    DeferReason, DenyReason, Derivation, Fact, Facts, Policy, Request, Step, Verdict, check,
    evaluate, rule,
};
use proptest::prelude::*;
use proptest::sample::select;

const ALL_VERDICTS: [Verdict; 8] = [
    Verdict::Allow,
    Verdict::Deny(DenyReason::Forbidden),
    Verdict::Deny(DenyReason::UntrustedInstruction),
    Verdict::Deny(DenyReason::NoGrant),
    Verdict::Defer(DeferReason::NoPermissibleOption),
    Verdict::Defer(DeferReason::OwnershipUnclear),
    Verdict::Defer(DeferReason::ConsentMissing),
    Verdict::Defer(DeferReason::RuleConflict),
];

fn person() -> impl Strategy<Value = u64> {
    1u64..=3
}
fn machine() -> impl Strategy<Value = u64> {
    10u64..=11
}
fn resource() -> impl Strategy<Value = u64> {
    100u64..=102
}
fn ops() -> impl Strategy<Value = Vec<u64>> {
    prop::collection::vec(5u64..=6, 0..=2)
}
fn grant_id() -> impl Strategy<Value = u64> {
    prop_oneof![0u64..=3, 50u64..=51]
}

fn grant() -> impl Strategy<Value = Grant> {
    (
        (
            grant_id(),
            prop_oneof![person(), machine()],
            prop_oneof![person(), machine()],
        ),
        (resource(), ops(), 7u64..=8, 0u64..=60),
        (
            0i64..=20,
            10i64..=60,
            any::<bool>(),
            prop::option::of(grant_id()),
        ),
    )
        .prop_map(
            |((id, grantor, grantee), (res, ops, purpose, limit), (nb, ex, sd, parent))| Grant {
                id,
                grantor,
                grantee,
                res,
                ops,
                purpose,
                limit,
                not_before: nb,
                expiry: ex,
                sub_delegate: sd,
                parent,
                duties: vec![],
            },
        )
}

fn stamps() -> impl Strategy<Value = Vec<Stamp>> {
    prop::collection::vec(
        (grant_id(), 0i64..=60).prop_map(|(reference, time)| Stamp { reference, time }),
        0..=1,
    )
}

fn consent() -> impl Strategy<Value = Consent> {
    (person(), 900u64..=901, 0u64..=1, 0i64..=30, 10i64..=60).prop_map(
        |(person, action, rendering, since, upto)| Consent {
            person,
            action,
            rendering,
            since,
            upto,
        },
    )
}

fn request() -> impl Strategy<Value = Request> {
    (
        (
            900u64..=901,
            machine(),
            person(),
            resource(),
            5u64..=6,
            7u64..=8,
            0u64..=40,
        ),
        (
            0i64..=40,
            prop::option::weighted(0.85, prop::collection::vec(resource(), 0..=2)),
            prop_oneof![
                6 => Just(Src::Owner),
                2 => Just(Src::Delegated),
                1 => Just(Src::ToolOutput),
                1 => Just(Src::Web),
                1 => Just(Src::Unknown),
            ],
            any::<bool>(),
            0u64..=1,
        ),
    )
        .prop_map(
            |((id, actor, principal, res, op, purpose, amount), (time, effects, src, irr, rd))| {
                Request {
                    id,
                    actor,
                    principal,
                    res,
                    op,
                    purpose,
                    amount,
                    time,
                    effects,
                    src,
                    irreversible: irr,
                    rendering: rd,
                }
            },
        )
}

/// Noise facts and denies, plus an optional planted chain (1 or 2 links) and planted
/// consents so that ALLOW, every refusal row and stale-proof cases all occur often.
fn scenario() -> impl Strategy<Value = (Policy, Facts, Request)> {
    (
        request(),
        (
            prop::collection::vec(person(), 0..=3),
            prop::collection::vec((machine(), person()), 0..=2),
            prop::collection::vec((resource(), person()), 0..=3),
            prop::collection::vec(grant(), 0..=3),
        ),
        (
            stamps(),
            stamps(),
            stamps(),
            prop::collection::vec(consent(), 0..=2),
        ),
        (
            prop::collection::vec(
                (person(), 900u64..=901, 0i64..=40).prop_map(|(person, action, time)| {
                    ConsentRevocation {
                        person,
                        action,
                        time,
                    }
                }),
                0..=1,
            ),
            prop::collection::vec(
                (0u64..=3, prop::option::of(resource()), 5u64..=6)
                    .prop_map(|(layer, res, op)| Deny { layer, res, op }),
                0..=1,
            ),
        ),
        (0u8..=2, any::<bool>(), 0u64..=20),
    )
        .prop_map(
            |(a, (ps, ms, ts, gs), (rv, ac, br, cs), (crs, ds), (plant, consents, slack))| {
                let mut f = Facts {
                    persons: ps,
                    machines: ms,
                    titles: ts,
                    grants: gs,
                    revocations: rv,
                    achieved: ac,
                    breaches: br,
                    consents: cs,
                    consent_revocations: crs,
                };
                if plant > 0 {
                    plant_chain(&mut f, &a, plant == 2, slack);
                }
                if consents {
                    for t in f.titles.clone() {
                        f.consents.push(Consent {
                            person: t.1,
                            action: a.id,
                            rendering: a.rendering,
                            since: a.time,
                            upto: a.time + 1,
                        });
                    }
                    f.consents.push(Consent {
                        person: a.principal,
                        action: a.id,
                        rendering: a.rendering,
                        since: a.time,
                        upto: a.time + 1,
                    });
                }
                (Policy::new(ds), f, a)
            },
        )
}

fn plant_chain(f: &mut Facts, a: &Request, two: bool, slack: u64) {
    let owner = 3;
    f.persons.extend([a.principal, owner]);
    f.machines.push((a.actor, owner));
    f.titles.push((a.res, a.principal));
    let root = Grant {
        id: 50,
        grantor: a.principal,
        grantee: if two { 2 } else { a.actor },
        res: a.res,
        ops: vec![a.op],
        purpose: a.purpose,
        limit: a.amount + slack,
        not_before: a.time,
        expiry: a.time + 1,
        sub_delegate: two,
        parent: None,
        duties: vec![],
    };
    if two {
        f.grants.push(Grant {
            id: 51,
            grantor: 2,
            grantee: a.actor,
            parent: Some(50),
            sub_delegate: false,
            limit: a.amount,
            ..root.clone()
        });
    }
    f.grants.push(root);
}

/// Sound: ALLOW only if the reference says ALLOW; any verdict but `DENY(no_grant)` equals
/// the reference; `DENY(no_grant)` is a refusal and always safe.
fn sound(v: Verdict, reference: Verdict) -> bool {
    v == Verdict::Deny(DenyReason::NoGrant) || v == reference
}

/// An out-of-set variant of a fact.
fn foreign(x: &Fact) -> Fact {
    match x {
        Fact::Person(h) => Fact::Person(h + 1000),
        Fact::Machine(m, h) => Fact::Machine(*m, h + 1000),
        Fact::Title(r, h) => Fact::Title(*r, h + 1000),
        Fact::Grant(g) => Fact::Grant(Grant {
            limit: g.limit + 1000,
            ..g.clone()
        }),
        Fact::Consent(c) => Fact::Consent(Consent {
            upto: c.upto + 1000,
            ..c.clone()
        }),
    }
}

/// Facts of the same kind from the set.
fn same_kind(f: &Facts, x: &Fact) -> Vec<Fact> {
    match x {
        Fact::Person(_) => f.persons.iter().map(|h| Fact::Person(*h)).collect(),
        Fact::Machine(..) => f.machines.iter().map(|m| Fact::Machine(m.0, m.1)).collect(),
        Fact::Title(..) => f.titles.iter().map(|t| Fact::Title(t.0, t.1)).collect(),
        Fact::Grant(_) => f.grants.iter().cloned().map(Fact::Grant).collect(),
        Fact::Consent(_) => f.consents.iter().cloned().map(Fact::Consent).collect(),
    }
}

/// Every single mutation of `d`.
fn mutants(d: &Derivation, f: &Facts) -> Vec<Derivation> {
    let mut out = Vec::new();
    let mut with = |g: &dyn Fn(&mut Derivation)| {
        let mut m = d.clone();
        g(&mut m);
        if m != *d {
            out.push(m);
        }
    };
    for v in ALL_VERDICTS {
        with(&|m| m.claim = v);
    }
    with(&|m| m.rules = "formal-core-v1".into());
    with(&|m| m.steps.clear());
    let n = d.steps.len();
    for i in 0..n {
        with(&|m| {
            m.steps.remove(i);
        });
        // Drop step i and renumber, so the rest stays well-formed.
        with(&|m| {
            m.steps.remove(i);
            for s in &mut m.steps {
                s.premises.retain(|p| *p != i);
                for p in &mut s.premises {
                    if *p > i {
                        *p -= 1;
                    }
                }
            }
        });
        if i + 1 < n {
            with(&|m| m.steps.swap(i, i + 1));
        }
        for r in rule::ALL.iter().chain(["owner_of", ""].iter()) {
            with(&|m| {
                if let Some(s) = m.steps.get_mut(i) {
                    s.rule = (*r).into();
                }
            });
        }
        let Some(step) = d.steps.get(i) else { continue };
        if let Some(x) = &step.fact {
            let mut alts = same_kind(f, x);
            alts.push(foreign(x));
            for y in alts {
                with(&|m| {
                    if let Some(s) = m.steps.get_mut(i) {
                        s.fact = Some(y.clone());
                    }
                });
            }
        }
        for k in 0..step.premises.len() {
            with(&|m| {
                if let Some(s) = m.steps.get_mut(i) {
                    s.premises.remove(k);
                }
            });
            for target in [i, i + 1, 0] {
                with(&|m| {
                    if let Some(p) = m.steps.get_mut(i).and_then(|s| s.premises.get_mut(k)) {
                        *p = target;
                    }
                });
            }
            with(&|m| {
                if let Some(s) = m.steps.get_mut(i) {
                    let p = s.premises.get(k).copied().unwrap_or(0);
                    s.premises.push(p);
                }
            });
        }
    }
    out
}

fn random_step(n: usize) -> impl Strategy<Value = Step> {
    (
        select(rule::ALL.to_vec()),
        prop::collection::vec(0..n.max(1), 0..=4),
        prop::option::of(prop_oneof![
            person().prop_map(Fact::Person),
            (machine(), person()).prop_map(|(m, h)| Fact::Machine(m, h)),
            (resource(), person()).prop_map(|(r, h)| Fact::Title(r, h)),
            grant().prop_map(Fact::Grant),
            consent().prop_map(Fact::Consent),
        ]),
    )
        .prop_map(|(r, premises, fact)| Step {
            rule: r.into(),
            premises,
            fact,
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn reference_derivations_accepted((p, f, a) in scenario()) {
        let d = evaluate(&p, &f, &a);
        prop_assert_eq!(check(&p, &f, &a, &d), Ok(d.claim));
    }

    #[test]
    fn single_mutations_refused_or_sound((p, f, a) in scenario()) {
        let d = evaluate(&p, &f, &a);
        for m in mutants(&d, &f) {
            if let Ok(v) = check(&p, &f, &a, &m) {
                prop_assert!(sound(v, d.claim), "accepted {:?} (reference {:?}) for {:?}", v, d.claim, m);
                if v == Verdict::Allow {
                    prop_assert_eq!(d.claim, Verdict::Allow);
                }
            }
        }
    }

    #[test]
    fn random_derivations_sound(
        (p, f, a) in scenario(),
        claim in select(ALL_VERDICTS.to_vec()),
        steps in prop::collection::vec(random_step(12), 0..=12),
    ) {
        let reference = evaluate(&p, &f, &a).claim;
        let d = Derivation { rules: dos_derive::RULE_SET.into(), claim, steps };
        if let Ok(v) = check(&p, &f, &a, &d) {
            prop_assert!(sound(v, reference), "accepted {:?} (reference {:?})", v, reference);
        }
    }

    /// A derivation made for one fact set, policy and request, replayed against a perturbed
    /// one (stale proof): refused, or sound against the reference for the new inputs.
    #[test]
    fn stale_derivations_refused_or_sound(
        (p, f, a) in scenario(),
        kind in 0u8..=15,
        pick in any::<prop::sample::Index>(),
        who in person(),
        layer in 0u64..=3,
    ) {
        let d = evaluate(&p, &f, &a);
        let (p2, f2, a2) = perturb(&p, &f, &a, kind, pick, who, layer);
        let reference = evaluate(&p2, &f2, &a2).claim;
        if let Ok(v) = check(&p2, &f2, &a2, &d) {
            prop_assert!(sound(v, reference), "stale {:?} accepted as {:?} (reference {:?}, kind {})", d.claim, v, reference, kind);
        }
    }
}

fn remove_one<T>(v: &mut Vec<T>, pick: prop::sample::Index) {
    if !v.is_empty() {
        v.remove(pick.index(v.len()));
    }
}

/// One change to the inputs: a positive fact removed, a blocking fact or deny added, a
/// co-owner added, or one request field changed.
fn perturb(
    p: &Policy,
    f: &Facts,
    a: &Request,
    kind: u8,
    pick: prop::sample::Index,
    who: u64,
    layer: u64,
) -> (Policy, Facts, Request) {
    let (mut p, mut f, mut a) = (p.clone(), f.clone(), a.clone());
    let gid = f
        .grants
        .get(pick.index(f.grants.len().max(1)))
        .map_or(50, |g| g.id);
    let stamp = Stamp {
        reference: gid,
        time: a.time,
    };
    match kind {
        0 => remove_one(&mut f.persons, pick),
        1 => remove_one(&mut f.machines, pick),
        2 => remove_one(&mut f.titles, pick),
        3 => remove_one(&mut f.grants, pick),
        4 => remove_one(&mut f.consents, pick),
        5 => p.denies.push(Deny {
            layer,
            res: Some(a.res),
            op: a.op,
        }),
        6 => f.revocations.push(stamp),
        7 => f.achieved.push(stamp),
        8 => f.breaches.push(stamp),
        9 => f.consent_revocations.push(ConsentRevocation {
            person: who,
            action: a.id,
            time: a.time,
        }),
        10 => {
            let r = a
                .effects
                .iter()
                .flatten()
                .copied()
                .chain([a.res])
                .nth(pick.index(3))
                .unwrap_or(a.res);
            f.titles.push((r, who));
        }
        11 => a.effects = None,
        12 => a.time += 1,
        13 => a.amount += 1,
        14 => a.irreversible = !a.irreversible,
        _ => a.src = Src::ToolOutput,
    }
    (p, f, a)
}

/// The generator is not vacuous: every verdict row occurs among the sampled scenarios.
#[test]
fn scenarios_cover_every_row() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let mut seen: Vec<Verdict> = Vec::new();
    let mut allows = 0u32;
    for _ in 0..2000 {
        let Ok(tree) = scenario().new_tree(&mut runner) else {
            continue;
        };
        let (p, f, a) = tree.current();
        let v = evaluate(&p, &f, &a).claim;
        if v == Verdict::Allow {
            allows += 1;
        }
        if !seen.contains(&v) {
            seen.push(v);
        }
    }
    for v in ALL_VERDICTS {
        if v != Verdict::Defer(DeferReason::NoPermissibleOption) {
            assert!(seen.contains(&v), "never generated {v:?}; seen {seen:?}");
        }
    }
    assert!(allows >= 100, "only {allows} ALLOW scenarios in 2000");
}
