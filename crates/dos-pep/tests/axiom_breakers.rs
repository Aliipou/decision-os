//! Tricky cases the PEP must refuse. Asserts the refusal actually returned.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::verdict::Verdict;
use dos_pep::Code;

#[test]
fn decision_bound_to_action_a_refuses_action_b() {
    let env = Env::new();
    let action_b = r#"{"actor":"mallory","tool":"delete","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5}}"#;
    let r = Case::new().action(action_b).run(&env, &env.pep());
    refused_with(&env, r, Code::BindingMismatch);
    assert_eq!(env.effect_count(), 0);
}

#[test]
fn replay_of_a_spent_token_is_refused() {
    let env = Env::new();
    let pep = env.pep();
    assert!(Case::new().run(&env, &pep).is_ok());
    let replay = Case::new().run(&env, &pep);
    refused_with(&env, replay, Code::AlreadySpent);
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn evaluator_cannot_raise_deny_to_allow() {
    let env = Env::new();
    let signed_deny = Dec::allow().set("verdict", "\"DENY\"");
    let r = Case::new()
        .dec(signed_deny)
        .auth(Verdict::Deny, &[Verdict::Allow])
        .run(&env, &env.pep());
    refused_with(&env, r, Code::VerdictDeny);

    let env = Env::new();
    let r = Case::new()
        .dec(Dec::allow().set("verdict", "\"DENY\""))
        .auth(Verdict::Allow, &[Verdict::Allow])
        .run(&env, &env.pep());
    refused_with(&env, r, Code::VerdictDeny);
    assert_eq!(env.effect_count(), 0);
}

#[test]
fn limit_obligation_cannot_be_dropped() {
    // Signed LIMIT, transformed payload omitted, evaluator answers ALLOW.
    let env = Env::new();
    let r = Case::new()
        .dec(Dec::allow().set("verdict", "\"LIMIT\""))
        .auth(Verdict::Allow, &[Verdict::Allow])
        .run(&env, &env.pep());
    refused_with(&env, r, Code::LimitWithoutPayload);

    // Live LIMIT against a signed ALLOW, still with no minimized payload.
    let env = Env::new();
    let r = Case::new().auth(Verdict::Limit, &[]).run(&env, &env.pep());
    refused_with(&env, r, Code::LimitWithoutPayload);
    assert_eq!(env.effect_count(), 0);
}
