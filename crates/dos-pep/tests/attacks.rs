//! Attacks from the brief, kept permanently.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::sign::{Domain, SigningKey};
use dos_pep::Code;
use std::sync::atomic::Ordering;

#[test]
fn decision_resigned_by_untrusted_key_is_refused() {
    let env = Env::new();
    let evil = SigningKey::from_bytes(&[9u8; 32]);
    let jcs = dos_core::canon::canonicalize(Dec::allow().json().as_bytes()).unwrap();
    let sig = evil.sign(Domain::Decision, &jcs).to_hex();
    let r = Case::new().sig(&sig).run(&env, &env.pep());
    refused_with(&env, r, Code::BadSignature);
}

#[test]
fn decision_for_one_action_cannot_authorize_another() {
    let env = Env::new();
    let other = r#"{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["a","b"],"nonce":"n1","payload":{"to":"evil","amt":5}}"#;
    let r = Case::new().action(other).run(&env, &env.pep());
    refused_with(&env, r, Code::BindingMismatch);
}

#[test]
fn label_order_is_not_a_binding_difference() {
    let env = Env::new();
    let reordered = ACTION.replace(r#"["b","a"]"#, r#"["a","b"]"#);
    assert!(Case::new().action(&reordered).run(&env, &env.pep()).is_ok());
}

#[test]
fn clock_moved_backwards_cannot_revive_expired_token() {
    let env = Env::new();
    let pep = env.pep();
    let r = Case::new().now(EXPIRES + 5).run(&env, &pep);
    refused_with(&env, r, Code::Expired);
    let r = Case::new().now(NOW).run(&env, &pep);
    refused_with(&env, r, Code::Expired);
}

#[test]
fn replay_through_a_second_pep_sharing_the_store() {
    let env = Env::new();
    assert!(Case::new().run(&env, &env.pep()).is_ok());
    let r = Case::new().run(&env, &env.pep());
    refused_with(&env, r, Code::AlreadySpent);
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn epoch_comes_from_trusted_source() {
    let env = Env::new();
    env.rev.min_epoch.store(5, Ordering::SeqCst);
    let r = Case::new()
        .dec(Dec::allow().set("epoch", "4"))
        .run(&env, &env.pep());
    refused_with(&env, r, Code::StaleEpoch);
    let ok = Case::new()
        .dec(Dec::allow().set("epoch", "5"))
        .run(&env, &env.pep());
    assert!(ok.is_ok());
}

#[test]
fn revocation_is_asked_about_capability_ids_and_token() {
    let env = Env::new();
    let d = Dec::allow().set("capability_ids", r#"["c1"]"#);
    assert!(Case::new().dec(d).run(&env, &env.pep()).is_ok());
    let seen = env.rev.seen.lock().unwrap().clone();
    assert_eq!(seen, vec![vec!["c1".to_string(), "tok-1".to_string()]]);
}

#[test]
fn trusted_kid_holding_the_conformance_test_key_is_refused() {
    let env = Env::new();
    let tk = SigningKey::from_bytes(&[
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ]);
    let kid = tk.kid().to_hex();
    env.keys
        .map
        .lock()
        .unwrap()
        .insert(kid.clone(), tk.verifying_key().to_bytes());
    let d = Dec::allow().set("kid", &format!("\"{kid}\""));
    let jcs = dos_core::canon::canonicalize(d.json().as_bytes()).unwrap();
    let sig = tk.sign(Domain::Decision, &jcs).to_hex();
    let r = Case::new().dec(d).sig(&sig).run(&env, &env.pep());
    refused_with(&env, r, Code::UntrustedKey);
}

#[test]
fn nan_and_unsafe_integers_in_decision_are_refused() {
    let env = Env::new();
    for bad in ["NaN", "9007199254740993", "1e999"] {
        let d = Dec::allow().set("issued_at_ms", bad);
        let r = Case::new()
            .bytes(d.json().as_bytes())
            .sig(&"0".repeat(128))
            .run(&env, &env.pep());
        refused_with(&env, r, Code::MalformedDecision);
    }
}

#[test]
fn swapping_the_transformed_payload_after_signing_is_refused() {
    let env = Env::new();
    let signed = Dec::allow()
        .set("verdict", r#""LIMIT""#)
        .set("transformed_payload", r#"{"to":"a"}"#);
    let sig = env.sign(&signed);
    let tampered = signed.set("transformed_payload", r#"{"to":"evil"}"#);
    let r = Case::new().dec(tampered).sig(&sig).run(&env, &env.pep());
    refused_with(&env, r, Code::BadSignature);
}
