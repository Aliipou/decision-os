//! End-to-end amendment verification: every refusal of `amend::verify`, each with the
//! smallest change from a valid envelope, and a real Lean run of the witness.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use dos_govern::GovError;
use dos_govern::amend::{self, Bundle, Change, Context, Envelope, OwnerSig, WitnessSig};
use dos_govern::issuers::{IssuerSet, KeySig};
use dos_govern::policy::{
    self, Act, Deny, Grant, Matter, Op, Policy, Registry, RightOp, VoteRule, core,
};
use dos_govern::sig::{GovDomain, PublicKey, Signer, sha256_hex};
use dos_govern::witness;

const C: [u8; 32] = [0xaa; 32];
const DAY: i64 = 86_400;

fn signer(i: u8) -> Signer {
    Signer::from_secret(&[i; 32])
}

struct World {
    current: Policy,
    registry: Registry,
    grants: Vec<Grant>,
    persons: BTreeMap<u64, PublicKey>,
    proposers: IssuerSet,
    witnesses: IssuerSet,
    first_seen: i64,
}

impl World {
    fn new() -> World {
        World {
            current: core(),
            registry: Registry {
                titles: vec![(100, 1)],
                disputed: vec![],
            },
            grants: vec![Grant {
                grantor: 1,
                grantee: 10,
                res: 100,
                op: Op::Right(RightOp::Disclose),
            }],
            persons: (1..=3u64).map(|i| (i, signer(i as u8).public())).collect(),
            proposers: IssuerSet::new(
                vec![
                    signer(20).public(),
                    signer(21).public(),
                    signer(22).public(),
                ],
                2,
            )
            .unwrap(),
            witnesses: IssuerSet::new(vec![signer(30).public(), signer(31).public()], 2).unwrap(),
            first_seen: 0,
        }
    }
    fn ctx(&self) -> Context<'_> {
        Context {
            constitution: C,
            current: &self.current,
            current_version: 4,
            registry: &self.registry,
            grants: &self.grants,
            persons: &self.persons,
            proposers: &self.proposers,
            witnesses: &self.witnesses,
            first_seen: self.first_seen,
        }
    }
}

fn loosen() -> Vec<Change> {
    vec![
        Change::AddCommons(200),
        Change::AddVote(VoteRule {
            matter: Matter::Schedule,
            scope: 200,
            k: 2,
            electorate: vec![1, 2, 3],
        }),
    ]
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
fn owner_act() -> Act {
    Act {
        res: 100,
        op: Op::Right(RightOp::Transfer),
        consenters: vec![1],
        yes: vec![],
        bound: vec![],
    }
}

/// A bundle whose witness fields match the world, unsigned.
fn draft(
    w: &World,
    changes: Vec<Change>,
    proposed_at: i64,
    not_before: i64,
    vested: Vec<u64>,
    act: Act,
) -> Bundle {
    let mut b = Bundle {
        constitution: C,
        base: w.current.hash().unwrap(),
        base_version: 4,
        version: 5,
        proposal: "RFC-0001".into(),
        proposed_at,
        not_before,
        changes,
        vested_signers: vested,
        nonvacuity: act,
        witness_model: witness::model_hash(),
        witness_source: String::new(),
    };
    fill_source(w, &mut b);
    b
}

fn fill_source(w: &World, b: &mut Bundle) {
    let next = amend::apply(&w.current, &b.changes).unwrap_or_else(|_| w.current.clone());
    let t = policy::tightens(&w.current, &next);
    b.witness_source = sha256_hex(amend::witness_source(b, &w.ctx(), &next, t).as_bytes());
}

fn sign(b: Bundle) -> Envelope {
    let body = b.signing_bytes().unwrap();
    let proposers = [20, 21]
        .iter()
        .map(|i| KeySig {
            key: signer(*i).public(),
            sig: signer(*i).sign(GovDomain::Amendment, &body),
        })
        .collect();
    let owners = b
        .vested_signers
        .iter()
        .map(|p| OwnerSig {
            person: *p,
            sig: signer(*p as u8).sign(GovDomain::Amendment, &body),
        })
        .collect();
    let axioms = vec![
        "Classical.choice".to_owned(),
        "Quot.sound".to_owned(),
        "propext".to_owned(),
    ];
    let payload =
        witness::attestation_payload(&b.witness_model, &b.witness_source, &axioms, "4.36.0")
            .unwrap();
    let witnesses = [30, 31]
        .iter()
        .map(|i| WitnessSig {
            key: signer(*i).public(),
            sig: signer(*i).sign(GovDomain::Witness, &payload),
            axioms: axioms.clone(),
            lean: "4.36.0".into(),
        })
        .collect();
    Envelope {
        bundle: b,
        proposers,
        owners,
        witnesses,
    }
}

#[test]
fn loosening_waits_out_the_notice() {
    let w = World::new();
    let env = sign(draft(&w, loosen(), 0, 7 * DAY, vec![], vote_act()));
    let v = amend::verify(&env, &w.ctx()).unwrap();
    assert_eq!(v.class, amend::Class::Loosening);
    assert!(!v.in_force(7 * DAY - 1));
    assert!(v.in_force(7 * DAY));
    let short = sign(draft(&w, loosen(), 0, 7 * DAY - 1, vec![], vote_act()));
    assert_eq!(
        amend::verify(&short, &w.ctx()),
        Err(GovError::NoticeTooShort)
    );
}

#[test]
fn backdating_gains_nothing() {
    let mut w = World::new();
    w.first_seen = 3 * DAY; // the instance first published the proposal on day 3
    let env = sign(draft(&w, loosen(), 0, 7 * DAY, vec![], vote_act()));
    assert_eq!(amend::verify(&env, &w.ctx()), Err(GovError::NoticeTooShort));
    let env = sign(draft(&w, loosen(), 0, 10 * DAY, vec![], vote_act()));
    assert!(amend::verify(&env, &w.ctx()).is_ok());
}

#[test]
fn loosening_cannot_shorten_its_own_notice() {
    let mut w = World::new();
    w.current.notice = 30 * DAY;
    let changes = vec![Change::SetNotice(7 * DAY)];
    let env = sign(draft(&w, changes.clone(), 0, 7 * DAY, vec![], owner_act()));
    assert_eq!(amend::verify(&env, &w.ctx()), Err(GovError::NoticeTooShort));
    let env = sign(draft(&w, changes, 0, 30 * DAY, vec![], owner_act()));
    assert!(amend::verify(&env, &w.ctx()).is_ok());
}

#[test]
fn tightening_is_immediate_but_vested_grants_need_their_grantor() {
    let w = World::new();
    let deny = Change::AddDeny(Deny {
        layer: 1,
        res: Some(100),
        op: Op::Right(RightOp::Disclose),
    });
    let env = sign(draft(&w, vec![deny.clone()], 0, 0, vec![], owner_act()));
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::VestedGrantReduced)
    );
    let env = sign(draft(&w, vec![deny], 0, 0, vec![1], owner_act()));
    let v = amend::verify(&env, &w.ctx()).unwrap();
    assert_eq!(v.class, amend::Class::Tightening);
    assert!(v.in_force(0));
    // a tightening that touches no vested grant needs no owner
    let other = Change::AddDeny(Deny {
        layer: 1,
        res: Some(100),
        op: Op::Right(RightOp::Delete),
    });
    assert!(
        amend::verify(
            &sign(draft(&w, vec![other], 0, 0, vec![], owner_act())),
            &w.ctx()
        )
        .is_ok()
    );
}

#[test]
fn declared_vested_signer_must_really_sign() {
    let w = World::new();
    let deny = Change::AddDeny(Deny {
        layer: 1,
        res: Some(100),
        op: Op::Right(RightOp::Disclose),
    });
    let mut env = sign(draft(&w, vec![deny], 0, 0, vec![1], owner_act()));
    env.owners[0].sig = signer(2).sign(GovDomain::Amendment, &env.bundle.signing_bytes().unwrap());
    assert_eq!(amend::verify(&env, &w.ctx()), Err(GovError::BadSignature));
}

#[test]
fn entrenched_core_cannot_be_amended() {
    let w = World::new();
    let cases: Vec<(Vec<Change>, GovError)> = vec![
        (
            vec![Change::RemoveDeny(policy::core_denies()[0])],
            GovError::NotAdmissible("core_deny_removed"),
        ),
        (
            vec![Change::AddDeny(Deny {
                layer: 0,
                res: None,
                op: Op::Other(7),
            })],
            GovError::NotAdmissible("new_layer0_deny"),
        ),
        (
            vec![Change::RemoveFloor(Op::Right(RightOp::Spend))],
            GovError::NotAdmissible("rights_floor_lowered"),
        ),
        (
            vec![Change::SetNotice(DAY)],
            GovError::NotAdmissible("notice_below_minimum"),
        ),
        (
            vec![
                Change::AddCommons(100),
                Change::AddVote(VoteRule {
                    matter: Matter::Schedule,
                    scope: 100,
                    k: 1,
                    electorate: vec![2],
                }),
            ],
            GovError::NotAdmissible("commons_over_owned"),
        ),
        (
            vec![
                Change::AddCommons(200),
                Change::AddVote(VoteRule {
                    matter: Matter::Schedule,
                    scope: 200,
                    k: 0,
                    electorate: vec![2],
                }),
            ],
            GovError::NotAdmissible("vote_rule"),
        ),
        (
            vec![Change::AddVote(VoteRule {
                matter: Matter::Schedule,
                scope: 300,
                k: 1,
                electorate: vec![2],
            })],
            GovError::NotAdmissible("vote_rule"),
        ),
        (
            vec![
                Change::AddCommons(200),
                Change::AddVote(VoteRule {
                    matter: Matter::Schedule,
                    scope: 200,
                    k: 1,
                    electorate: vec![2, 2],
                }),
            ],
            GovError::NotAdmissible("vote_rule"),
        ),
    ];
    for (changes, expect) in cases {
        let env = sign(draft(&w, changes.clone(), 0, 30 * DAY, vec![], owner_act()));
        assert_eq!(amend::verify(&env, &w.ctx()), Err(expect), "{changes:?}");
    }
}

#[test]
fn clarity_regression_refused() {
    let mut w = World::new();
    w.current.commons = vec![200];
    let env = sign(draft(
        &w,
        vec![Change::RemoveCommons(200)],
        0,
        0,
        vec![],
        owner_act(),
    ));
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::ClarityRegression)
    );
}

#[test]
fn non_vacuity_needed() {
    let w = World::new();
    let nobody = Act {
        consenters: vec![],
        ..owner_act()
    };
    let env = sign(draft(&w, loosen(), 0, 7 * DAY, vec![], nobody));
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::NonVacuityFailed)
    );
}

#[test]
fn identity_signatures_and_witness_checks() {
    let w = World::new();
    let good = sign(draft(&w, loosen(), 0, 7 * DAY, vec![], vote_act()));
    assert!(amend::verify(&good, &w.ctx()).is_ok());

    let mut b = good.bundle.clone();
    b.constitution = [0xbb; 32];
    assert_eq!(
        amend::verify(&sign(b), &w.ctx()),
        Err(GovError::ConstitutionMismatch)
    );
    let mut b = good.bundle.clone();
    b.base = [0; 32];
    assert_eq!(
        amend::verify(&sign(b), &w.ctx()),
        Err(GovError::BaseMismatch)
    );
    let mut b = good.bundle.clone();
    b.version = 6;
    assert_eq!(
        amend::verify(&sign(b), &w.ctx()),
        Err(GovError::VersionNotNext)
    );
    let mut b = good.bundle.clone();
    b.changes = vec![Change::RemoveCommons(999)];
    assert_eq!(
        amend::verify(&sign(b), &w.ctx()),
        Err(GovError::ChangeNotApplicable)
    );

    // one proposer, or a proposer outside the set, is not enough
    let mut env = good.clone();
    env.proposers.truncate(1);
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::NotEnoughSigners)
    );
    let mut env = good.clone();
    env.proposers[1] = KeySig {
        key: signer(99).public(),
        sig: signer(99).sign(GovDomain::Amendment, &good.bundle.signing_bytes().unwrap()),
    };
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::NotEnoughSigners)
    );
    // a signed bundle edited afterwards
    let mut env = good.clone();
    env.bundle.proposal = "RFC-0002".into();
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::NotEnoughSigners)
    );

    // witness: model, source, axioms, count
    let mut b = good.bundle.clone();
    b.witness_model = "00".repeat(32);
    assert_eq!(
        amend::verify(&sign(b), &w.ctx()),
        Err(GovError::WitnessModelMismatch)
    );
    let mut b = good.bundle.clone();
    b.witness_source = "00".repeat(32);
    assert_eq!(
        amend::verify(&sign(b), &w.ctx()),
        Err(GovError::WitnessSourceMismatch)
    );
    let mut env = good.clone();
    env.witnesses.truncate(1);
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::NotEnoughSigners)
    );
    let mut env = good.clone();
    env.witnesses[1].axioms.push("Lean.ofReduceBool".into());
    assert_eq!(amend::verify(&env, &w.ctx()), Err(GovError::WitnessAxioms));
    let mut env = good.clone();
    env.witnesses[1] = env.witnesses[0].clone();
    assert_eq!(
        amend::verify(&env, &w.ctx()),
        Err(GovError::NotEnoughSigners)
    );
    // the witness is of the instance state: a changed registry invalidates it
    let mut w2 = World::new();
    w2.registry.titles.push((101, 2));
    assert_eq!(
        amend::verify(&good, &w2.ctx()),
        Err(GovError::WitnessSourceMismatch)
    );
}

#[test]
fn envelope_wire_round_trip_and_strict() {
    let w = World::new();
    let env = sign(draft(&w, loosen(), 0, 7 * DAY, vec![], vote_act()));
    let bytes = env.to_json().unwrap();
    let back = Envelope::from_json(&bytes).unwrap();
    assert_eq!(back, env);
    assert!(amend::verify(&back, &w.ctx()).is_ok());
    let text = String::from_utf8(bytes).unwrap();
    for bad in [
        text.replacen("\"kind\":\"add_commons\"", "\"kind\":\"add_axiom\"", 1),
        text.replacen("{\"bundle\":", "{\"extra\":1,\"bundle\":", 1),
        text.replacen(
            "\"format\":\"dos-amendment/v1\"",
            "\"format\":\"dos-amendment/v2\"",
            1,
        ),
        text.replacen("\"proposal\":\"RFC-0001\"", "\"proposal\":\"\"", 1),
    ] {
        assert!(Envelope::from_json(bad.as_bytes()).is_err(), "{bad}");
    }
}

/// The machine-checked witness: run Lean on the generated source. Needs Lean; run with
/// `DOS_LEAN=<path to lean> cargo test -p dos-govern -- --ignored`.
#[test]
#[ignore = "runs Lean; set DOS_LEAN"]
fn lean_checks_the_witness() {
    let lean = std::env::var("DOS_LEAN").expect("DOS_LEAN");
    let w = World::new();
    let dir = std::env::temp_dir().join(format!("dos-govern-witness-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (changes, nb, vested, act) in [
        (loosen(), 7 * DAY, vec![], vote_act()),
        (
            vec![Change::AddDeny(Deny {
                layer: 1,
                res: Some(100),
                op: Op::Right(RightOp::Disclose),
            })],
            0,
            vec![1],
            owner_act(),
        ),
    ] {
        let b = draft(&w, changes, 0, nb, vested, act);
        let next = amend::apply(&w.current, &b.changes).unwrap();
        let src = amend::witness_source(&b, &w.ctx(), &next, policy::tightens(&w.current, &next));
        let report = witness::run_lean(std::path::Path::new(&lean), &src, &dir).unwrap();
        assert_eq!(report.source, b.witness_source);
        assert_eq!(report.model, b.witness_model);
        // a witness for a bundle the Rust verifier refuses must not check in Lean either
        let bad = draft(&w, loosen(), 0, 7 * DAY - 1, vec![], vote_act());
        let bad_next = amend::apply(&w.current, &bad.changes).unwrap();
        let bad_src = amend::witness_source(&bad, &w.ctx(), &bad_next, false);
        assert_eq!(
            witness::run_lean(std::path::Path::new(&lean), &bad_src, &dir),
            Err(GovError::WitnessFailed)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
