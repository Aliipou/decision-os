//! E13 (owner decision 2026-12-02): the PEP bounds how far one call can move its clock.
//! A `now` more than `max_skew` ahead of `last accepted now + monotonic elapsed` is refused
//! `clock_jump`, audited, and the high-water mark is not raised.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_core::verdict::Verdict;
use dos_pep::{Class, Code, DEFAULT_MAX_SKEW_MS, MonotonicClock};
use proptest::prelude::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// A monotonic source the test moves by hand.
struct FakeMono(AtomicU64);
impl FakeMono {
    fn new() -> FakeMono {
        FakeMono(AtomicU64::new(1_000_000))
    }
    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}
impl MonotonicClock for FakeMono {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

const SKEW: i64 = 300_000;
const YEAR_2099_MS: i64 = 4_070_908_800_000;

/// A decision valid over [issued, expires) for a token, at realistic wall-clock times.
fn dec_at(token: &str, issued: i64, expires: i64) -> Dec {
    Dec::allow()
        .set("token_id", &format!("\"{token}\""))
        .set("issued_at_ms", &issued.to_string())
        .set("token_expires_at_ms", &expires.to_string())
}

fn case_at(token: &str, issued: i64, expires: i64, now: i64) -> Case {
    Case::new()
        .dec(dec_at(token, issued, expires))
        .token(token)
        .now(now)
}

const T0: i64 = 1_800_000_000_000; // 2027-01-15, a realistic host time

#[test]
fn default_max_skew_is_five_minutes() {
    assert_eq!(DEFAULT_MAX_SKEW_MS, 5 * 60 * 1000);
    assert_eq!(Code::ClockJump.as_str(), "clock_jump");
    assert_eq!(Code::ClockJump.class(), Class::Denied);
}

#[test]
fn year_2099_jump_is_refused_audited_and_does_not_expire_later_decisions() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let before = pep.high_water();
    assert_eq!(before, Some(T0));

    let r = case_at("t2", T0 - 10, T0 + 3_600_000, YEAR_2099_MS).run(&env, &pep);
    let e = refused_with(&env, r, Code::ClockJump);
    assert!(e.audit.is_ok(), "clock_jump must be audited");
    let last = env.audit.texts().last().cloned().unwrap();
    assert!(last.contains(r#""code":"clock_jump""#), "{last}");
    assert!(
        last.contains(&format!(r#""now_unix_ms":{YEAR_2099_MS}"#)),
        "{last}"
    );
    assert_eq!(
        pep.high_water(),
        before,
        "a refused jump must not raise the mark"
    );

    // One minute of real time later, a decision valid for the next hour still runs.
    mono.advance(60_000);
    assert!(
        case_at("t3", T0, T0 + 3_600_000, T0 + 60_000)
            .run(&env, &pep)
            .is_ok()
    );
    assert_eq!(env.effect_count(), 2);
}

#[test]
fn small_forward_drift_is_accepted() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    // Wall clock ahead of monotonic by 2 minutes after 10 s: within the skew.
    mono.advance(10_000);
    assert!(
        case_at("t2", T0 - 10, T0 + 3_600_000, T0 + 130_000)
            .run(&env, &pep)
            .is_ok()
    );
    assert_eq!(pep.high_water(), Some(T0 + 130_000));
    // Exactly at the bound: accepted. One ms past it: refused.
    mono.advance(1_000);
    let bound = T0 + 130_000 + 1_000 + SKEW;
    let r = case_at("t3", T0 - 10, T0 + 3_600_000, bound + 1).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
    assert!(
        case_at("t4", T0 - 10, T0 + 3_600_000, bound)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn bound_grows_with_monotonic_elapsed_time() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 86_400_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let r = case_at("t2", T0 - 10, T0 + 86_400_000, T0 + 3_600_000).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
    mono.advance(3_600_000);
    assert!(
        case_at("t3", T0 - 10, T0 + 86_400_000, T0 + 3_600_000)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn configurable_skew() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, 1_000);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let r = case_at("t2", T0 - 10, T0 + 3_600_000, T0 + 1_001).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
    assert!(
        case_at("t3", T0 - 10, T0 + 3_600_000, T0 + 1_000)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn backwards_time_still_cannot_revive_an_expired_token() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 1_000_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    mono.advance(2_000_000);
    let r = case_at("t2", T0 - 10, T0 + 1_000_000, T0 + 2_000_000).run(&env, &pep);
    refused_with(&env, r, Code::Expired);
    let r = case_at("t2", T0 - 10, T0 + 1_000_000, T0 + 10).run(&env, &pep);
    refused_with(&env, r, Code::Expired);
    assert_eq!(pep.high_water(), Some(T0 + 2_000_000));
}

#[test]
fn the_default_pep_bounds_the_step_too() {
    // Pep::new uses the process monotonic clock and the 5 minute default.
    let env = Env::new();
    let pep = env.pep();
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let r = case_at("t2", T0 - 10, T0 + 3_600_000, YEAR_2099_MS).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
    assert!(
        case_at("t3", T0 - 10, T0 + 3_600_000, T0 + 1)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn out_of_range_now_is_still_bad_time_and_touches_no_clock_state() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let r = case_at("t2", T0 - 10, T0 + 3_600_000, i64::MAX).run(&env, &pep);
    refused_with(&env, r, Code::BadTime);
    assert_eq!(pep.high_water(), Some(T0));
}

#[test]
fn a_monotonic_source_going_backwards_only_tightens_the_bound() {
    struct Backwards(AtomicU64);
    impl MonotonicClock for Backwards {
        fn now_ms(&self) -> u64 {
            self.0.fetch_sub(1_000_000, Ordering::SeqCst)
        }
    }
    let env = Env::new();
    let mono = Backwards(AtomicU64::new(u64::MAX / 2));
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let r = case_at("t2", T0 - 10, T0 + 3_600_000, T0 + SKEW + 1).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
    assert!(
        case_at("t3", T0 - 10, T0 + 3_600_000, T0 + SKEW)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn negative_skew_is_treated_as_zero() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, -5);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    assert!(
        case_at("t2", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let r = case_at("t3", T0 - 10, T0 + 3_600_000, T0 + 1).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Over a random walk of (monotonic step, wall-clock offset) pairs: a call is refused
    /// `clock_jump` iff its `now` is more than the skew ahead of the anchor extrapolated by
    /// monotonic time; the effect never runs then; the mark never moves on a refusal.
    #[test]
    fn clock_jump_iff_beyond_bound_and_mark_unchanged(
        skew in 0i64..600_000,
        steps in proptest::collection::vec((0u64..1_000_000, -2_000_000i64..4_000_000), 1..12),
    ) {
        let env = Env::new();
        let mono = FakeMono::new();
        let pep = env.pep().with_clock(&mono, skew);
        let expires = T0 + 1_000_000_000;
        // model: (last accepted now, monotonic at that moment)
        let mut anchor: Option<(i64, u64)> = None;
        for (i, (dm, offset)) in steps.into_iter().enumerate() {
            mono.advance(dm);
            let now = T0 + offset;
            let token = format!("p{i}");
            let mark_before = pep.high_water();
            let effects_before = env.effect_count();
            let r = case_at(&token, T0 - 3_000_000, expires, now).run(&env, &pep);
            let jump = match anchor {
                None => false,
                Some((last, at)) => {
                    let elapsed = i64::try_from(mono.now_ms() - at).unwrap();
                    now > last + elapsed + skew
                }
            };
            if jump {
                let e = r.expect_err("must refuse");
                prop_assert_eq!(e.code, Code::ClockJump);
                prop_assert!(e.audit.is_ok());
                prop_assert_eq!(env.effect_count(), effects_before);
                prop_assert_eq!(pep.high_water(), mark_before);
            } else {
                prop_assert!(r.is_ok(), "now={} anchor={:?}: {:?}", now, anchor, r.err().map(|e| e.code));
                match anchor {
                    Some((last, _)) if now < last => {}
                    _ => anchor = Some((now, mono.now_ms())),
                }
                prop_assert_eq!(pep.high_water(), anchor.map(|a| a.0));
            }
        }
    }
}

#[test]
fn exact_boundary_is_accepted_and_moves_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    mono.advance(7_000);
    let bound = T0 + 7_000 + SKEW;
    assert!(
        case_at("t2", T0 - 10, T0 + 3_600_000, bound)
            .run(&env, &pep)
            .is_ok()
    );
    assert_eq!(pep.high_water(), Some(bound));
    assert_eq!(env.effect_count(), 2);
}

#[test]
fn one_ms_over_the_boundary_is_refused_audited_and_leaves_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    mono.advance(7_000);
    let entries = env.audit.texts().len();
    let r = case_at("t2", T0 - 10, T0 + 3_600_000, T0 + 7_000 + SKEW + 1).run(&env, &pep);
    let e = refused_with(&env, r, Code::ClockJump);
    assert!(e.audit.is_ok());
    assert_eq!(
        env.audit.texts().len(),
        entries + 1,
        "exactly one refused entry"
    );
    assert_eq!(pep.high_water(), Some(T0));
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn huge_jump_is_refused_and_leaves_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    // the largest in-range `now` the pipeline would otherwise accept
    for now in [YEAR_2099_MS, T0 + 365 * 86_400_000, i64::MAX / 4] {
        let r = case_at("t2", T0 - 10, T0 + 3_600_000, now).run(&env, &pep);
        let code = r.err().map(|e| e.code);
        assert!(
            matches!(code, Some(Code::ClockJump | Code::BadTime)),
            "{now}: {code:?}"
        );
        assert_eq!(pep.high_water(), Some(T0));
    }
    assert!(
        case_at("t3", T0 - 10, T0 + 3_600_000, T0 + 1)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn backwards_step_is_accepted_clamped_and_does_not_move_the_anchor() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    mono.advance(60_000);
    // an hour behind: accepted, effective time stays T0
    assert!(
        case_at("t2", T0 - 3_600_000, T0 + 3_600_000, T0 - 3_600_000)
            .run(&env, &pep)
            .is_ok()
    );
    assert_eq!(pep.high_water(), Some(T0));
    // the anchor did not move: the bound still counts the 60 s since T0
    let bound = T0 + 60_000 + SKEW;
    let r = case_at("t3", T0 - 10, T0 + 3_600_000, bound + 1).run(&env, &pep);
    refused_with(&env, r, Code::ClockJump);
    assert!(
        case_at("t4", T0 - 10, T0 + 3_600_000, bound)
            .run(&env, &pep)
            .is_ok()
    );
}

#[test]
fn repeated_jump_attempts_are_each_refused_and_never_walk_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    assert!(
        case_at("t1", T0 - 10, T0 + 3_600_000, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let entries = env.audit.texts().len();
    for i in 0..50 {
        let r = case_at(&format!("j{i}"), T0 - 10, T0 + 3_600_000, T0 + SKEW + 1).run(&env, &pep);
        refused_with(&env, r, Code::ClockJump);
        assert_eq!(pep.high_water(), Some(T0));
    }
    assert_eq!(
        env.audit.texts().len(),
        entries + 50,
        "every refusal audited"
    );
    assert_eq!(env.effect_count(), 1);
    // repeated accepted calls at the same `now` keep working
    for i in 0..5 {
        assert!(
            case_at(&format!("s{i}"), T0 - 10, T0 + 3_600_000, T0)
                .run(&env, &pep)
                .is_ok()
        );
    }
    assert_eq!(pep.high_water(), Some(T0));
}

#[test]
fn live_authority_still_applies_after_clock_check() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep().with_clock(&mono, SKEW);
    let r = case_at("t1", T0 - 10, T0 + 3_600_000, T0)
        .auth(Verdict::Deny, &[])
        .run(&env, &pep);
    refused_with(&env, r, Code::VerdictDeny);
    // a refusal for another reason still accepted the clock reading
    assert_eq!(pep.high_water(), Some(T0));
}
