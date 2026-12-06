//! Fixed cases: the Lean witnesses of CoreV2.lean (ground truth from `decide`) and one test
//! per refusal class of the checker.

use dos_derive::model::{Consent, ConsentRevocation, Deny, Grant, Src, Stamp};
use dos_derive::{
    CheckError, DeferReason, DenyReason, Derivation, Fact, Facts, MAX_PREMISES, MAX_STEPS, Policy,
    Request, Step, Verdict, check, evaluate, rule,
};

/// CoreV2.g0
fn g0() -> Grant {
    Grant {
        id: 0,
        grantor: 1,
        grantee: 10,
        res: 100,
        ops: vec![5],
        purpose: 7,
        limit: 50,
        not_before: 0,
        expiry: 1000,
        sub_delegate: false,
        parent: None,
        duties: vec![],
    }
}

/// CoreV2.db0
fn db0() -> Facts {
    Facts {
        persons: vec![1, 2],
        machines: vec![(10, 1)],
        titles: vec![(100, 1), (101, 2)],
        grants: vec![g0()],
        ..Facts::default()
    }
}

/// CoreV2.a0 without its chain.
fn a0() -> Request {
    Request {
        id: 900,
        actor: 10,
        principal: 1,
        res: 100,
        op: 5,
        purpose: 7,
        amount: 10,
        time: 20,
        effects: Some(vec![]),
        src: Src::Owner,
        irreversible: false,
        rendering: 0,
    }
}

fn none() -> Policy {
    Policy::new(vec![])
}

fn roundtrip(p: &Policy, f: &Facts, a: &Request) -> Verdict {
    let d = evaluate(p, f, a);
    assert_eq!(check(p, f, a, &d), Ok(d.claim), "{d:?}");
    d.claim
}

#[test]
fn lean_consistent() {
    assert_eq!(roundtrip(&none(), &db0(), &a0()), Verdict::Allow);
}

#[test]
fn lean_witness_deny_no_grant() {
    let f = Facts {
        grants: vec![],
        ..db0()
    };
    assert_eq!(
        roundtrip(&none(), &f, &a0()),
        Verdict::Deny(DenyReason::NoGrant)
    );
}

#[test]
fn lean_witness_defer_ownership_unclear() {
    let a = Request {
        effects: None,
        ..a0()
    };
    assert_eq!(
        roundtrip(&none(), &db0(), &a),
        Verdict::Defer(DeferReason::OwnershipUnclear)
    );
}

#[test]
fn lean_witness_defer_consent_missing() {
    let a = Request {
        effects: Some(vec![101]),
        ..a0()
    };
    assert_eq!(
        roundtrip(&none(), &db0(), &a),
        Verdict::Defer(DeferReason::ConsentMissing)
    );
}

#[test]
fn lean_witness_defer_rule_conflict() {
    let p = Policy::new(vec![Deny {
        layer: 2,
        res: Some(100),
        op: 5,
    }]);
    assert_eq!(
        roundtrip(&p, &db0(), &a0()),
        Verdict::Defer(DeferReason::RuleConflict)
    );
}

#[test]
fn hard_deny_and_untrusted() {
    let p = Policy::new(vec![Deny {
        layer: 0,
        res: None,
        op: 5,
    }]);
    assert_eq!(
        roundtrip(&p, &db0(), &a0()),
        Verdict::Deny(DenyReason::Forbidden)
    );
    let a = Request {
        src: Src::Web,
        ..a0()
    };
    assert_eq!(
        roundtrip(&none(), &db0(), &a),
        Verdict::Deny(DenyReason::UntrustedInstruction)
    );
}

#[test]
fn two_link_chain_with_consent_allows() {
    let root = Grant {
        grantee: 2,
        sub_delegate: true,
        ..g0()
    };
    let leaf = Grant {
        id: 1,
        grantor: 2,
        grantee: 10,
        parent: Some(0),
        limit: 20,
        ..g0()
    };
    let f = Facts {
        grants: vec![leaf, root],
        consents: vec![Consent {
            person: 2,
            action: 900,
            rendering: 0,
            since: 0,
            upto: 100,
        }],
        ..db0()
    };
    let a = Request {
        effects: Some(vec![101]),
        ..a0()
    };
    assert_eq!(roundtrip(&none(), &f, &a), Verdict::Allow);
    // The consent revoked before t: consent missing, never allow.
    let f2 = Facts {
        consent_revocations: vec![ConsentRevocation {
            person: 2,
            action: 900,
            time: 5,
        }],
        ..f.clone()
    };
    assert_eq!(
        roundtrip(&none(), &f2, &a),
        Verdict::Defer(DeferReason::ConsentMissing)
    );
    // The stale ALLOW derivation is refused against the new facts.
    let d = evaluate(&none(), &f, &a);
    assert_eq!(
        check(&none(), &f2, &a, &d),
        Err(CheckError::RuleFails { step: 14 })
    );
}

#[test]
fn revoked_grant_stale_derivation_refused() {
    let d = evaluate(&none(), &db0(), &a0());
    let f = Facts {
        revocations: vec![Stamp {
            reference: 0,
            time: 20,
        }],
        ..db0()
    };
    assert!(check(&none(), &f, &a0(), &d).is_err());
    assert_eq!(
        roundtrip(&none(), &f, &a0()),
        Verdict::Deny(DenyReason::NoGrant)
    );
}

#[test]
fn stale_allow_under_new_deny_or_unknown_effects_refused() {
    let d = evaluate(&none(), &db0(), &a0());
    for layer in 0..=2 {
        let p = Policy::new(vec![Deny {
            layer,
            res: Some(100),
            op: 5,
        }]);
        assert_eq!(
            check(&p, &db0(), &a0(), &d),
            Err(CheckError::RuleFails { step: 11 })
        );
    }
    let a = Request {
        effects: None,
        ..a0()
    };
    assert_eq!(
        check(&none(), &db0(), &a, &d),
        Err(CheckError::RuleFails { step: 9 })
    );
}

#[test]
fn empty_facts_never_allow() {
    // CoreV2.no_allow_from_empty_facts: the db0 proof against an empty fact set.
    let d = evaluate(&none(), &db0(), &a0());
    assert_eq!(
        check(&none(), &Facts::default(), &a0(), &d),
        Err(CheckError::FactNotInSet { step: 0 })
    );
}

#[test]
fn claim_alone_is_not_trusted() {
    let d = Derivation {
        rules: dos_derive::RULE_SET.into(),
        claim: Verdict::Allow,
        steps: vec![],
    };
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::MissingRoot)
    );
    // A refusal claim that does not follow from the facts is refused too.
    let d = Derivation {
        claim: Verdict::Defer(DeferReason::OwnershipUnclear),
        ..d
    };
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::ConclusionMismatch)
    );
}

#[test]
fn unknown_rule_cycle_fact_not_in_set() {
    let good = evaluate(&none(), &db0(), &a0());
    let mut d = good.clone();
    if let Some(s) = d.steps.get_mut(3) {
        s.rule = "owner_of".into();
    }
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::UnknownRule { step: 3 })
    );

    let mut d = good.clone();
    if let Some(s) = d.steps.get_mut(3) {
        s.premises = vec![0, 3, 2];
    }
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::Cycle {
            step: 3,
            premise: 3
        })
    );
    let mut d = good.clone();
    if let Some(s) = d.steps.get_mut(3) {
        s.premises = vec![0, 1, 7];
    }
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::Cycle {
            step: 3,
            premise: 7
        })
    );

    let mut d = good.clone();
    if let Some(s) = d.steps.get_mut(0) {
        s.fact = Some(Fact::Grant(Grant {
            limit: 1_000,
            ..g0()
        }));
    }
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::FactNotInSet { step: 0 })
    );
}

#[test]
fn oversized_refused() {
    let fact = Step {
        rule: rule::FACT.into(),
        premises: vec![],
        fact: Some(Fact::Person(1)),
    };
    let d = Derivation {
        rules: dos_derive::RULE_SET.into(),
        claim: Verdict::Allow,
        steps: vec![fact.clone(); MAX_STEPS + 1],
    };
    assert_eq!(check(&none(), &db0(), &a0(), &d), Err(CheckError::TooLarge));
    let wide = Step {
        rule: rule::CONSENTS_OK.into(),
        premises: vec![0; MAX_PREMISES + 1],
        fact: None,
    };
    let d = Derivation {
        steps: vec![fact, wide],
        ..d
    };
    assert_eq!(check(&none(), &db0(), &a0(), &d), Err(CheckError::TooLarge));
}

#[test]
fn rule_set_and_unused_step() {
    let mut d = evaluate(&none(), &db0(), &a0());
    d.rules = "formal-core-v1".into();
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::RuleSetMismatch)
    );
    let mut d = evaluate(&none(), &db0(), &a0());
    d.steps.insert(
        0,
        Step {
            rule: rule::TRUSTED.into(),
            premises: vec![],
            fact: None,
        },
    );
    for s in &mut d.steps {
        for p in &mut s.premises {
            *p += 1;
        }
    }
    assert_eq!(
        check(&none(), &db0(), &a0(), &d),
        Err(CheckError::UnusedStep { step: 0 })
    );
}

#[test]
fn omitted_coowner_refused() {
    // A co-owner's consent step removed from consents_ok: the checker enumerates the
    // co-owners itself, so the derivation no longer proves ConsentsOK.
    let f = Facts {
        consents: vec![Consent {
            person: 2,
            action: 900,
            rendering: 0,
            since: 0,
            upto: 100,
        }],
        ..db0()
    };
    let a = Request {
        effects: Some(vec![101]),
        ..a0()
    };
    let mut d = evaluate(&none(), &f, &a);
    assert_eq!(d.claim, Verdict::Allow);
    let cok = d.steps.iter().position(|s| s.rule == rule::CONSENTS_OK);
    if let Some(s) = cok.and_then(|i| d.steps.get_mut(i)) {
        s.premises.clear();
    }
    assert!(matches!(
        check(&none(), &f, &a, &d),
        Err(CheckError::RuleFails { .. })
    ));
}
