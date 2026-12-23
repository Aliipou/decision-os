//! Failure injected between steps; `unknown_outcomes`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::canon::{Value, parse_strict};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Request, unknown_outcomes};
use std::sync::atomic::Ordering;

/// Parsed audit entries as the sink would store them (with an `entry_hash`).
fn stored(env: &Env) -> Vec<Value> {
    env.audit
        .texts()
        .iter()
        .map(|t| match parse_strict(t.as_bytes()).unwrap() {
            Value::Object(mut f) => {
                f.push(("entry_hash".into(), Value::String(sha_hex(t.as_bytes()))));
                Value::Object(f)
            }
            o => o,
        })
        .collect()
}

#[test]
fn audit_down_means_no_effect_and_token_stays_unspent() {
    let env = Env::new();
    let pep = env.pep();
    env.audit.fail_all.store(true, Ordering::SeqCst);
    let r = Case::new().run(&env, &pep);
    let e = refused_with(&env, r, Code::AuditUnavailable);
    assert!(e.audit.is_err());
    env.audit.fail_all.store(false, Ordering::SeqCst);
    assert!(Case::new().run(&env, &pep).is_ok());
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn outcome_write_failure_does_not_unrun_the_effect_but_is_reported() {
    let env = Env::new();
    env.audit.fail_at.store(1, Ordering::SeqCst);
    let ok = Case::new().run(&env, &env.pep()).unwrap();
    assert!(ok.outcome.is_err());
    assert_eq!(env.effect_count(), 1);
    assert_eq!(
        unknown_outcomes(&stored(&env)),
        vec![ok.intent.entry_hash.clone()]
    );
    let r = Case::new().run(&env, &env.pep());
    refused_with(&env, r, Code::AlreadySpent);
}

#[test]
fn failed_spend_after_intent_writes_a_not_run_outcome() {
    let env = Env::new();
    env.spent.fail.store(true, Ordering::SeqCst);
    let r = Case::new().run(&env, &env.pep());
    let e = refused_with(&env, r, Code::SpentStoreUnavailable);
    assert!(e.audit.is_ok());
    let log = env.audit.texts();
    assert_eq!(log.len(), 2);
    assert!(log[1].contains(r#""executed":false"#), "{}", log[1]);
    assert!(unknown_outcomes(&stored(&env)).is_empty());
}

#[test]
fn panicking_effect_is_caught_after_the_spend_and_recorded() {
    let env = Env::new();
    let pep = env.pep();
    let bytes = Dec::allow().json().into_bytes();
    let sig = env.sign(&Dec::allow());
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let r = pep.execute(&req, |_p| -> Result<(), ()> {
        std::panic::resume_unwind(Box::new("boom"))
    });
    let e = r.err().unwrap();
    assert_eq!(e.code, Code::EffectPanicked);
    assert!(
        env.audit
            .texts()
            .last()
            .unwrap()
            .contains(r#""result":"panicked""#)
    );
    let r = Case::new().run(&env, &pep);
    refused_with(&env, r, Code::AlreadySpent);
}

#[test]
fn unknown_outcomes_is_empty_for_complete_pairs() {
    let env = Env::new();
    Case::new().run(&env, &env.pep()).unwrap();
    assert!(unknown_outcomes(&stored(&env)).is_empty());
}
