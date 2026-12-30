//! Property tests (non-amplification, replay, window, garbage) and the concurrency test.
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
use proptest::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn verdict() -> impl Strategy<Value = Verdict> {
    prop::sample::select(Verdict::ALL.to_vec())
}

fn signed_dec(v: Verdict) -> Dec {
    let mut d = Dec::allow().set("verdict", &format!("\"{}\"", v.as_str()));
    if v == Verdict::Limit {
        d = d.set("transformed_payload", r#"{"to":"r"}"#);
    }
    if v == Verdict::Contain {
        d = d.set("containment", r#"{"allowed_tools":["send"]}"#);
    }
    d
}

proptest! {
    /// Non-amplification: the effect runs only if the signed verdict, the live authority
    /// and every evaluator are each permitting (given the obligations are dischargeable).
    #[test]
    fn effect_runs_only_if_every_input_permits(
        signed in verdict(), auth in verdict(), evs in prop::collection::vec(verdict(), 0..5)
    ) {
        let env = Env::new();
        let r = Case::new().dec(signed_dec(signed)).auth(auth, &evs).run(&env, &env.pep());
        let all_permit = signed.is_permitting() && auth.is_permitting() && evs.iter().all(|v| v.is_permitting());
        // a live LIMIT or CONTAIN over a signed ALLOW needs obligations the ALLOW lacks
        let effective = evs.iter().fold(dos_core::verdict::meet(signed, auth), |a, b| dos_core::verdict::meet(a, *b));
        let dischargeable = match effective {
            Verdict::Limit => signed == Verdict::Limit,
            Verdict::Contain => signed == Verdict::Contain,
            _ => true,
        };
        // E14: a LIMIT from any input owes a minimized payload, which only a signed LIMIT
        // decision carries here, even when a stricter permitting verdict won the meet.
        let limit_owed = signed == Verdict::Limit
            || auth == Verdict::Limit
            || evs.contains(&Verdict::Limit);
        let dischargeable = dischargeable && (!limit_owed || signed == Verdict::Limit);
        prop_assert_eq!(r.is_ok(), all_permit && dischargeable);
        prop_assert_eq!(env.effect_count(), usize::from(all_permit && dischargeable));
        if !auth.is_permitting() {
            let env3 = Env::new();
            prop_assert!(Case::new().dec(signed_dec(signed)).auth(auth, &[]).run(&env3, &env3.pep()).is_err());
            prop_assert_eq!(env3.effect_count(), 0);
        }
    }

    /// Evaluator order never changes the outcome.
    #[test]
    fn evaluator_order_is_irrelevant(auth in verdict(), evs in prop::collection::vec(verdict(), 0..5)) {
        let mut rev = evs.clone();
        rev.reverse();
        let (e1, e2) = (Env::new(), Env::new());
        let a = Case::new().auth(auth, &evs).run(&e1, &e1.pep()).is_ok();
        let b = Case::new().auth(auth, &rev).run(&e2, &e2.pep()).is_ok();
        prop_assert_eq!(a, b);
    }

    /// Replay: however many times a decision is presented, at most one effect runs.
    #[test]
    fn replays_run_the_effect_at_most_once(n in 1usize..8) {
        let env = Env::new();
        let pep = env.pep();
        let mut ok = 0;
        for _ in 0..n {
            match Case::new().run(&env, &pep) {
                Ok(_) => ok += 1,
                Err(e) => prop_assert_eq!(e.code, Code::AlreadySpent),
            }
        }
        prop_assert_eq!(ok, 1);
        prop_assert_eq!(env.effect_count(), 1);
    }

    /// The validity window is exactly [issued, expires).
    #[test]
    fn validity_window_is_exact(now in -20_000i64..30_000) {
        let env = Env::new();
        let r = Case::new().now(now).run(&env, &env.pep());
        prop_assert_eq!(r.is_ok(), (ISSUED..EXPIRES).contains(&now));
    }

    /// Garbage never panics and never runs the effect.
    #[test]
    fn garbage_never_executes(
        d in prop::collection::vec(any::<u8>(), 0..200),
        s in ".{0,200}",
        a in prop::collection::vec(any::<u8>(), 0..200)
    ) {
        let env = Env::new();
        let pep = env.pep();
        let req = dos_pep::Request {
            decision: &d, signature: &s, action: &a, token_id: "t", now_unix_ms: NOW,
            authority: Verdict::Allow, evaluators: &[],
        };
        let r = pep.execute(&req, |_| -> Result<(), ()> { Ok(()) });
        prop_assert!(r.is_err());
    }
}

#[test]
fn sixteen_threads_one_decision_exactly_one_effect() {
    let env = Env::new();
    let pep = env.pep();
    let wins = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| {
                if Case::new().run(&env, &pep).is_ok() {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::SeqCst), 1);
    assert_eq!(env.effect_count(), 1);
}
