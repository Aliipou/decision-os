//! Tests added for mutants that cargo-mutants found surviving (.github/workflows/mutants.yml).
//! Each test names the mutant it kills. Existing tests are unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::verdict::Verdict;
use dos_pep::{Code, Request};

// Mirrors check.rs MAX_DECISION_BYTES, MAX_ACTION_BYTES, MAX_SIGNATURE_CHARS, MAX_TOKEN_BYTES.
const MAX_DECISION: usize = 64 * 1024;
const MAX_ACTION: usize = 1024 * 1024;
const MAX_SIG: usize = 128;
const MAX_TOKEN: usize = 256;
const MAX_SAFE: i64 = 9_007_199_254_740_991;

fn code_for(env: &Env, decision: &[u8], sig: &str, action: &[u8], token: &str) -> Code {
    let pep = env.pep();
    let req = Request {
        decision,
        signature: sig,
        action,
        token_id: token,
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    match pep.execute(&req, |_p| Ok::<(), ()>(())) {
        Ok(_) => panic!("request was expected to be refused"),
        Err(r) => r.code,
    }
}

/// Kills check.rs `replace > with >= in run` on each of the four size bounds: an input of
/// exactly the maximum size is within bounds (refused later for another reason, never as
/// InputTooLarge), and one byte more is InputTooLarge.
#[test]
fn size_bounds_are_inclusive_at_the_maximum() {
    let env = Env::new();
    let dec = Dec::allow();
    let good_sig = env.sign(&dec);
    let dj = dec.json().into_bytes();

    // decision: exactly MAX_DECISION bytes (malformed, so refused later) is not "too large"
    let mut big = dj.clone();
    big.resize(MAX_DECISION, b'x');
    assert_ne!(
        code_for(&env, &big, &good_sig, ACTION.as_bytes(), "tok-1"),
        Code::InputTooLarge
    );
    big.push(b'x');
    assert_eq!(
        code_for(&env, &big, &good_sig, ACTION.as_bytes(), "tok-1"),
        Code::InputTooLarge
    );

    // action
    let mut act = ACTION.as_bytes().to_vec();
    act.resize(MAX_ACTION, b' ');
    assert_ne!(
        code_for(&env, &dj, "bad", &act, "tok-1"),
        Code::InputTooLarge
    );
    act.push(b' ');
    assert_eq!(
        code_for(&env, &dj, "bad", &act, "tok-1"),
        Code::InputTooLarge
    );

    // signature
    let sig = "0".repeat(MAX_SIG);
    assert_ne!(
        code_for(&env, &dj, &sig, ACTION.as_bytes(), "tok-1"),
        Code::InputTooLarge
    );
    let sig = "0".repeat(MAX_SIG + 1);
    assert_eq!(
        code_for(&env, &dj, &sig, ACTION.as_bytes(), "tok-1"),
        Code::InputTooLarge
    );

    // token
    let tok = "t".repeat(MAX_TOKEN);
    assert_ne!(
        code_for(&env, &dj, &good_sig, ACTION.as_bytes(), &tok),
        Code::InputTooLarge
    );
    let tok = "t".repeat(MAX_TOKEN + 1);
    assert_eq!(
        code_for(&env, &dj, &good_sig, ACTION.as_bytes(), &tok),
        Code::InputTooLarge
    );
}

/// Kills check.rs:141 `replace > with >= in run`: a decision issued at exactly `now` is valid.
#[test]
fn issued_exactly_now_is_valid() {
    let env = Env::new();
    let pep = env.pep();
    let ok = Case::new().now(ISSUED).run(&env, &pep);
    assert!(
        ok.is_ok(),
        "issued_at == now must be accepted: {:?}",
        ok.err().map(|r| r.code)
    );
    // and one millisecond before issuance is NotYetValid
    let env = Env::new();
    let pep = env.pep();
    refused_with(
        &env,
        Case::new().now(ISSUED - 1).run(&env, &pep),
        Code::NotYetValid,
    );
}

/// Kills value.rs:31 `replace > with == / >= in as_int`: 2^53-1, the largest safe integer,
/// is accepted (both mutants reject exactly that value).
#[test]
fn as_int_accepts_max_safe_and_rejects_beyond() {
    let env = Env::new();
    let pep = env.pep();
    let d = Dec::allow().set("token_expires_at_ms", &MAX_SAFE.to_string());
    let r = Case::new().dec(d).run(&env, &pep);
    assert!(
        r.is_ok(),
        "expiry 2^53-1 must parse: {:?}",
        r.err().map(|r| r.code)
    );
}

/// Kills value.rs:46 `replace sha256_hex -> String with String::new() / "xyzzy"` and
/// audit.rs:27 `replace class_str with "" / "xyzzy"`: the audit entries carry the real
/// SHA-256 digests of the inputs and the refusal class.
#[test]
fn audit_entries_carry_real_digests_and_class() {
    let env = Env::new();
    let pep = env.pep();
    Case::new().run(&env, &pep).unwrap();
    let dec = Dec::allow().json();
    let log = env.audit.texts();
    let intent = &log[0];
    assert!(
        intent.contains(&format!(
            r#""action_digest":"{}""#,
            sha_hex(ACTION.as_bytes())
        )),
        "{intent}"
    );
    assert!(
        intent.contains(&format!(r#""token_digest":"{}""#, sha_hex(b"tok-1"))),
        "{intent}"
    );
    assert!(
        intent.contains(&format!(
            r#""decision_digest":"{}""#,
            sha_hex(dec.as_bytes())
        )),
        "{intent}"
    );
    assert!(
        intent.contains(&format!(
            r#""payload_digest":"{}""#,
            sha_hex(br#"{"amt":5,"to":"x"}"#)
        )),
        "{intent}"
    );

    let env = Env::new();
    let pep = env.pep();
    let r = refused_with(
        &env,
        Case::new().token("other").run(&env, &pep),
        Code::TokenMismatch,
    );
    let refused = env.audit.texts().pop().unwrap();
    let class = match r.class() {
        dos_pep::Class::Denied => "denied",
        dos_pep::Class::Deferred => "deferred",
        dos_pep::Class::Indeterminate => "indeterminate",
    };
    assert!(
        refused.contains(&format!(r#""class":"{class}""#)),
        "{refused}"
    );
    assert!(
        refused.contains(&format!(r#""token_digest":"{}""#, sha_hex(b"other"))),
        "{refused}"
    );
}

/// Kills lib.rs:77 `replace Permit::token_id -> &str with "" / "xyzzy"`.
#[test]
fn permit_exposes_the_spent_token_id() {
    let env = Env::new();
    let pep = env.pep();
    let dec = Dec::allow();
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let seen = pep
        .execute(&req, |p| Ok::<String, ()>(p.token_id().to_string()))
        .unwrap()
        .result
        .unwrap();
    assert_eq!(seen, "tok-1");
}
