//! Properties over random record sequences. 128 cases each: every case signs and verifies
//! dozens of Ed25519 signatures, which is slow in debug builds; raise with PROPTEST_CASES.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_core::sign::SigningKey;
use dos_core::verdict::Verdict;
use dos_registry::record::{Kind, l, n, s};
use dos_registry::{Access, Record, Title};
use proptest::prelude::*;

const OBJECTS: [&str; 4] = ["f", "g", "water:w", "park"];

/// A random record about a random object/person, signed by `signers`.
fn random_record(
    kind: usize,
    o: usize,
    p: u8,
    q: u8,
    nonce: u64,
    signers: &[&SigningKey],
) -> Record {
    let o = OBJECTS[o % OBJECTS.len()];
    let kind = Kind::ALL[1 + kind % (Kind::ALL.len() - 1)];
    let d = |x: &str| s(&x.repeat(32));
    let fields = match kind {
        Kind::RegisterPerson => vec![
            ("person", s(&kid(p))),
            ("key", s(&pk(p).verifying_key().to_hex())),
        ],
        Kind::RegisterEntity => vec![
            ("entity", s("entity:e")),
            ("class", s("private")),
            ("members", l(&[kid(p)])),
        ],
        Kind::AmendEntity => vec![("entity", s("entity:e")), ("members", l(&[kid(q)]))],
        Kind::Acquire => vec![
            ("object", s(o)),
            ("claimant", s(&kid(p))),
            ("basis", s("improvement")),
            ("evidence", d("ab")),
            ("witnesses", l(&[kid(q)])),
        ],
        Kind::CreateArtifact => vec![
            ("artifact", s(o)),
            ("agent_key", s(&pk(p).verifying_key().to_hex())),
            ("chain", dos_core::canon::Value::Array(vec![])),
        ],
        Kind::Transfer => vec![
            ("object", s(o)),
            ("to", l(&[kid(q)])),
            ("kind", s("deed")),
            ("terms", d("cd")),
        ],
        Kind::Will => vec![
            ("object", s(o)),
            ("testator", s(&kid(p))),
            ("heirs", l(&[kid(q)])),
        ],
        Kind::Succession => vec![("object", s(o)), ("deceased", s(&kid(p)))],
        Kind::Challenge => vec![
            ("object", s(o)),
            ("challenger", s(&kid(p))),
            ("grounds", d("ef")),
        ],
        Kind::Withdraw => vec![("object", s(o)), ("challenger", s(&kid(p)))],
        Kind::Appoint => vec![
            ("object", s(o)),
            ("party", s(&kid(p))),
            ("arbiter", s(&kid(q))),
        ],
        Kind::Adjudicate => vec![
            ("object", s(o)),
            ("arbiter", s(&kid(p))),
            ("award", l(&[kid(q)])),
            ("forum", s("court")),
            ("decision", d("12")),
        ],
        Kind::DedicateCommons => vec![("object", s(o))],
        Kind::JointMandate => vec![
            ("object", s(o)),
            ("actor", s(&kid(p))),
            ("expires_at_ms", n(LATER as u64)),
        ],
        Kind::RevokeMandate => vec![("object", s(o)), ("actor", s(&kid(p))), ("by", s(&kid(q)))],
        Kind::AttestDeath | Kind::AttestIncapacity | Kind::RestoreCapacity | Kind::Genesis => {
            vec![("person", s(&kid(p)))]
        }
    };
    rec(kind, nonce, fields, signers)
}

fn titles(w: &W) -> Vec<Option<Title>> {
    OBJECTS
        .iter()
        .map(|o| w.reg.object(o).map(|e| e.title.clone()))
        .collect()
}

/// A world with persons 1..=4, f owned by 1, g joint 1+2, park dedicated, a challenge
/// pending on nothing.
fn world() -> W {
    let mut w = W::with(4);
    w.own("f", 1, 2);
    w.own("g", 1, 3);
    w.transfer("g", &[kid(1), kid(2)], &[&pk(1), &pk(2)])
        .unwrap();
    w.own("park", 3, 4);
    let r = rec(
        Kind::DedicateCommons,
        w.nonce("park"),
        vec![("object", s("park"))],
        &[&pk(3)],
    );
    w.apply(&r).unwrap();
    w
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// No record signed only by the operator and/or attestors changes any title.
    #[test]
    fn operator_and_attestors_never_change_title(
        ops in proptest::collection::vec((0usize..32, 0usize..4, 1u8..6, 1u8..6, 0u64..4, 0u8..16), 1..12)
    ) {
        let mut w = world();
        let before = titles(&w);
        let op = operator();
        let a = [ak(1), ak(2), ak(3)];
        for (kind, o, p, q, dn, mask) in ops {
            let mut signers: Vec<&SigningKey> = vec![];
            if mask & 1 != 0 { signers.push(&op); }
            for (i, k) in a.iter().enumerate() {
                if mask & (2 << i) != 0 { signers.push(k); }
            }
            let nonce = w.nonce(OBJECTS[o % OBJECTS.len()]).saturating_sub(dn % 2);
            let r = random_record(kind, o, p, q, nonce, &signers);
            let _ = w.apply(&r);
            w.now += 7;
        }
        prop_assert_eq!(titles(&w), before);
    }

    /// Whatever any parties sign: a disputed object is never ALLOW, a commons object is
    /// never exclusively ALLOWed, an unknown object is never ALLOW, and DEFER routes only
    /// to registered persons.
    #[test]
    fn lookup_invariants_hold_in_every_reachable_state(
        ops in proptest::collection::vec((0usize..32, 0usize..4, 1u8..6, 1u8..6, 0u8..64), 1..20)
    ) {
        let mut w = world();
        let keys: Vec<SigningKey> = (1..=5).map(pk).collect();
        let a = [ak(1), ak(2)];
        for (kind, o, p, q, mask) in ops {
            let mut signers: Vec<&SigningKey> = vec![];
            for (i, k) in keys.iter().enumerate() {
                if mask & (1 << i) != 0 { signers.push(k); }
            }
            if mask & 32 != 0 { signers.extend(a.iter()); }
            let r = random_record(kind, o, p, q, w.nonce(OBJECTS[o % OBJECTS.len()]), &signers);
            let _ = w.apply(&r);
            w.now += 300;
            for obj in OBJECTS.iter().chain(["nobody"].iter()) {
                for who in 1..=5u8 {
                    for acc in [Access::Use, Access::Exclusive] {
                        let d = w.reg.decide(obj, &kid(who), acc, w.now);
                        for r in &d.route_to {
                            prop_assert!(w.reg.person(r).is_some());
                        }
                        let t = w.reg.object(obj).map(|e| e.title.clone());
                        if matches!(t, Some(Title::Disputed { .. })) {
                            prop_assert_ne!(d.verdict, Verdict::Allow);
                        }
                        if w.reg.is_commons(obj) && acc == Access::Exclusive {
                            prop_assert_eq!(d.verdict, Verdict::Deny);
                        }
                        if t.is_none() && !w.reg.is_commons(obj) {
                            prop_assert_ne!(d.verdict, Verdict::Allow);
                        }
                        if d.verdict == Verdict::Allow && !w.reg.is_commons(obj) {
                            // ALLOW only to a living root of an undisputed holding
                            let Some(Title::Held { holders, .. }) = t else {
                                return Err(TestCaseError::fail("allow without holding"));
                            };
                            prop_assert!(w.reg.roots_of(&holders).unwrap().contains(&kid(who)));
                            prop_assert!(w.reg.is_living(&kid(who)));
                        }
                        let dr = w.reg.decide_root(obj, &kid(who), acc, w.now);
                        if w.reg.is_commons(obj) {
                            prop_assert_ne!(dr.verdict, Verdict::Allow);
                        }
                    }
                }
            }
        }
    }
}
