//! Red team (review/rt-pep). Tests named `rt_fail_*` reproduce a finding and FAIL until it
//! is fixed; `rt_hold_*` pin an attack that was tried and held. See findings/pep-redteam.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::canon::parse_strict;
use dos_core::verdict::Verdict;
use dos_pep::{Code, Request, unknown_outcomes};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- findings

/// RT-PEP-01. Signed LIMIT demands a minimized payload; a live CONTAIN verdict (meet is
/// CONTAIN) silently drops that obligation and the raw payload runs.
#[test]
fn rt_fail_signed_limit_obligation_survives_live_contain() {
    let dec = Dec::allow()
        .set("verdict", "\"LIMIT\"")
        .set("containment", r#"{"allowed_tools":["send"]}"#);
    // Alone, the signed LIMIT without a transformed payload is refused.
    let env = Env::new();
    let alone = Case::new().dec(dec.clone()).run(&env, &env.pep());
    assert_eq!(alone.err().map(|e| e.code), Some(Code::LimitWithoutPayload));
    // With a live CONTAIN it must still be refused (or the payload minimized).
    let env2 = Env::new();
    let r = Case::new()
        .dec(dec)
        .auth(Verdict::Contain, &[])
        .run(&env2, &env2.pep());
    assert!(
        r.is_err(),
        "raw payload ran although the signed verdict was LIMIT"
    );
    assert_eq!(env2.effect_count(), 0);
}

/// A `now` outside the safe range is refused as bad_time and the refusal
/// entry is written (held).
#[test]
fn rt_hold_bad_time_refusal_is_audited() {
    for now in [i64::MAX, i64::MIN, 9_007_199_254_740_992] {
        let env = Env::new();
        let r = Case::new().now(now).run(&env, &env.pep());
        let e = r.err().unwrap();
        assert_eq!(e.code, Code::BadTime);
        assert!(
            e.audit.is_ok(),
            "now={now}: refusal not audited: {:?}",
            e.audit
        );
        assert_eq!(env.audit.texts().len(), 1, "now={now}");
    }
}

/// RT-PEP-03. `unknown_outcomes` is quadratic in the log size (Vec::contains per intent).
#[test]
fn rt_fail_unknown_outcomes_scales_linearly() {
    let n = 20_000;
    let mut entries = Vec::with_capacity(2 * n);
    for i in 0..n {
        let h = format!("{i:064x}");
        entries.push(
            parse_strict(format!(r#"{{"kind":"intent","entry_hash":"{h}"}}"#).as_bytes()).unwrap(),
        );
    }
    for i in 0..n {
        let h = format!("{i:064x}");
        entries.push(
            parse_strict(format!(r#"{{"kind":"outcome","intent_hash":"{h}"}}"#).as_bytes())
                .unwrap(),
        );
    }
    let t = Instant::now();
    let unknown = unknown_outcomes(&entries);
    assert!(unknown.is_empty());
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "{} entries took {:?}",
        2 * n,
        t.elapsed()
    );
}

// ---------------------------------------------------------------- held

#[test]
fn rt_hold_concurrent_replay_runs_the_effect_once() {
    let env = Env::new();
    let pep = env.pep();
    let ok = std::sync::atomic::AtomicUsize::new(0);
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                barrier.wait();
                if Case::new().run(&env, &pep).is_ok() {
                    ok.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(ok.load(Ordering::SeqCst), 1);
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn rt_hold_panicking_effect_keeps_token_spent_and_is_audited() {
    let env = Env::new();
    let pep = env.pep();
    let c = Case::new();
    let sig = env.sign(&c.dec);
    let bytes = c.dec.json().into_bytes();
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: c.action.as_bytes(),
        token_id: &c.token,
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let r = pep.execute(&req, |_p| -> Result<(), ()> { panic!("boom") });
    assert_eq!(r.err().map(|e| e.code), Some(Code::EffectPanicked));
    let texts = env.audit.texts();
    assert!(texts.last().unwrap().contains("\"panicked\""));
    refused_with(&env, c.run(&env, &pep), Code::AlreadySpent);
}

#[test]
fn rt_hold_deep_nesting_refused_not_crashed() {
    let env = Env::new();
    let deep = format!("{}{}", "[".repeat(30_000), "]".repeat(30_000));
    let r = Case::new().bytes(deep.as_bytes()).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::MalformedDecision));
    let action = format!(
        r#"{{"payload":{{"a":{}{}}}}}"#,
        "[".repeat(500_000),
        "]".repeat(500_000)
    );
    let r = Case::new().action(&action).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::MalformedAction));
}

#[test]
fn rt_hold_duplicate_keys_refused() {
    let env = Env::new();
    let json = Dec::allow().json();
    let dup = json.replacen('{', r#"{"verdict":"DENY","#, 1);
    let r = Case::new().bytes(dup.as_bytes()).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::MalformedDecision));
    let a = r#"{"actor":"alice","actor":"bob","tool":"send","nonce":"n1","payload":{}}"#;
    let r = Case::new().action(a).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::MalformedAction));
}

#[test]
fn rt_hold_uppercase_kid_and_signature_refused() {
    let env = Env::new();
    let kid = signing_key().kid().to_hex().to_uppercase();
    let d = Dec::allow().set("kid", &format!("\"{kid}\""));
    let r = Case::new().dec(d).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::BadKid));
    let sig = env.sign(&Dec::allow()).to_uppercase();
    let r = Case::new().sig(&sig).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::BadSignature));
}

#[test]
fn rt_hold_composition_never_more_permissive() {
    for auth in Verdict::ALL {
        for ev in [
            vec![],
            vec![Verdict::Allow],
            vec![Verdict::Deny],
            vec![Verdict::Defer],
        ] {
            let env = Env::new();
            let d = Dec::allow()
                .set("containment", r#"{"allowed_tools":["send"]}"#)
                .set("transformed_payload", r#"{"amt":1}"#);
            let r = Case::new().dec(d).auth(auth, &ev).run(&env, &env.pep());
            let blocked = |v: &Verdict| matches!(v, Verdict::Deny | Verdict::Defer);
            let denied = blocked(&auth) || ev.iter().any(blocked);
            assert_eq!(r.is_err(), denied, "{auth:?} {ev:?}");
        }
    }
}

#[test]
fn rt_hold_expiry_boundary_negative_now_and_epoch() {
    let env = Env::new();
    let r = Case::new().now(EXPIRES).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::Expired));
    let env = Env::new();
    assert!(Case::new().now(EXPIRES - 1).run(&env, &env.pep()).is_ok());
    let env = Env::new();
    let r = Case::new().now(-5).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::NotYetValid));
    let env = Env::new();
    env.rev.min_epoch.store(1, Ordering::SeqCst);
    let r = Case::new().run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::StaleEpoch));
    let r = Case::new()
        .dec(Dec::allow().set("epoch", "-1"))
        .run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::MalformedDecision));
}

#[test]
fn rt_hold_clock_never_goes_backwards() {
    let env = Env::new();
    let pep = env.pep();
    let r = Case::new().now(EXPIRES + 10).run(&env, &pep);
    assert_eq!(r.err().map(|e| e.code), Some(Code::Expired));
    let r = Case::new().now(NOW).run(&env, &pep);
    assert_eq!(r.err().map(|e| e.code), Some(Code::Expired));
}

#[test]
fn rt_hold_ambiguous_tool_and_capability() {
    let env = Env::new();
    let a = r#"{"actor":"alice","tool":"other","capability":"tool:send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5}}"#;
    let r = Case::new().action(a).run(&env, &env.pep());
    assert_eq!(r.err().map(|e| e.code), Some(Code::AmbiguousAction));
}
