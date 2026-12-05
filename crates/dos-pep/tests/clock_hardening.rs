//! Fix round for the E13 red team (findings/e13-redteam.md): the rules added to close
//! RT-E13-01 to 06, each pinned beyond the red team's own repros (tests/redteam_e13.rs).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_pep::{Class, Code, MIN_RESYNC_SPAN_MS, MonotonicClock, RESYNC_READINGS};
use std::sync::atomic::{AtomicU64, Ordering};

const SKEW: i64 = 300_000;
const T0: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;
const MIN: i64 = 60_000;

struct FakeMono(AtomicU64);
impl FakeMono {
    fn new() -> FakeMono {
        FakeMono(AtomicU64::new(1_000_000))
    }
    fn advance(&self, ms: i64) {
        self.0
            .fetch_add(u64::try_from(ms).unwrap(), Ordering::SeqCst);
    }
}
impl MonotonicClock for FakeMono {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn case_at(token: &str, issued: i64, expires: i64, now: i64) -> Case {
    Case::new()
        .dec(
            Dec::allow()
                .set("token_id", &format!("\"{token}\""))
                .set("issued_at_ms", &issued.to_string())
                .set("token_expires_at_ms", &expires.to_string()),
        )
        .token(token)
        .now(now)
}

#[test]
fn constants_and_new_code() {
    assert_eq!(RESYNC_READINGS, 5);
    assert_eq!(MIN_RESYNC_SPAN_MS, 60_000);
    assert_eq!(Code::ClockUnavailable.as_str(), "clock_unavailable");
    assert_eq!(Code::ClockUnavailable.class(), Class::Indeterminate);
}

/// Suspend with a stopped monotonic source, then calls one minute apart: the resync
/// happens on the call that completes `max(2 * skew, 1 min)` of consistent readings; that
/// call is still refused `clock_jump`, its single refused entry records the resync, and the
/// next call runs.
#[test]
fn resync_is_one_audited_refusal_then_calls_run() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + 24 * HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let mut wall = T0 + 10 * MIN;
    let mut resync_at = None;
    for i in 0..20 {
        mono.advance(MIN);
        wall += MIN;
        let before = env.audit.texts().len();
        let r = case_at(&format!("t{}", i + 1), T0 - 10, T0 + 24 * HOUR, wall).run(&env, &pep);
        if r.is_ok() {
            resync_at.get_or_insert(i);
            continue;
        }
        let e = refused_with(&env, r, Code::ClockJump);
        assert!(e.audit.is_ok());
        assert_eq!(env.audit.texts().len(), before + 1, "exactly one entry");
        let last = env.audit.texts().last().cloned().unwrap();
        if last.contains("clock_resync") {
            assert!(
                last.contains(&format!(r#""clock_resync_from_unix_ms":{T0}"#)),
                "{last}"
            );
            assert_eq!(pep.high_water(), Some(wall));
        } else {
            assert_eq!(pep.high_water(), Some(T0));
        }
    }
    // the readings from i = 0 must span 2 * skew = 10 min: the 11th reading (i = 10)
    // completes the resync and is refused; i = 11 is the first to run
    assert_eq!(resync_at, Some(11));
}

/// The anchor moves only once the resync's refused entry is durable.
#[test]
fn resync_does_not_move_the_anchor_when_its_entry_cannot_be_written() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + 24 * HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let mut wall = T0 + 10 * MIN;
    for i in 0..10 {
        mono.advance(MIN);
        wall += MIN;
        let r = case_at(&format!("t{}", i + 1), T0 - 10, T0 + 24 * HOUR, wall).run(&env, &pep);
        refused_with(&env, r, Code::ClockJump);
    }
    // the 11th reading would resync: make its audit write fail
    env.audit.fail_all.store(true, Ordering::SeqCst);
    mono.advance(MIN);
    wall += MIN;
    let r = case_at("t11", T0 - 10, T0 + 24 * HOUR, wall).run(&env, &pep);
    let e = r.err().unwrap();
    assert_eq!(e.code, Code::ClockJump);
    assert!(e.audit.is_err());
    assert_eq!(
        pep.high_water(),
        Some(T0),
        "unaudited resync moved the anchor"
    );
    env.audit.fail_all.store(false, Ordering::SeqCst);
    assert_eq!(env.effect_count(), 1);
}

/// Wall readings that do not advance with the monotonic source never resync.
#[test]
fn inconsistent_jumps_never_resync() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + 24 * HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    for i in 0..40 {
        mono.advance(MIN);
        // wall alternates between two far points: never consistent with monotonic time
        let wall = if i % 2 == 0 {
            T0 + 2 * HOUR
        } else {
            T0 + 4 * HOUR
        };
        let r = case_at(&format!("j{i}"), T0 - 10, T0 + 24 * HOUR, wall).run(&env, &pep);
        refused_with(&env, r, Code::ClockJump);
        assert_eq!(pep.high_water(), Some(T0));
    }
}

/// A captured decision that is already expired (valid signature, so it reaches `settle`)
/// cannot walk the mark ahead of real time: its readings are not vouched, so they move the
/// mark at most by monotonic elapsed time and never resync.
#[test]
fn replayed_expired_decision_cannot_walk_or_resync_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let old_expires = T0 - HOUR;
    for k in 1..=12 {
        let r = case_at("old", T0 - 2 * HOUR, old_expires, T0 + k * SKEW).run(&env, &pep);
        let code = r.err().map(|e| e.code);
        assert!(
            matches!(code, Some(Code::Expired | Code::ClockJump)),
            "{code:?}"
        );
    }
    assert_eq!(pep.high_water(), Some(T0), "zero monotonic time passed");
    // consistent far-future readings from the expired decision over 30 min: no resync
    for i in 0..30 {
        mono.advance(MIN);
        let now = T0 + 5 * HOUR + i * MIN;
        let r = case_at("old", T0 - 2 * HOUR, old_expires, now).run(&env, &pep);
        refused_with(&env, r, Code::ClockJump);
    }
    assert!(pep.high_water().unwrap() <= T0 + 30 * MIN);
    // a fresh decision at real time still runs
    assert!(
        case_at("t1", T0, T0 + 2 * HOUR, T0 + 30 * MIN)
            .run(&env, &pep)
            .is_ok()
    );
}

/// The first anchor has no monotonic bound, so it must be vouched by the signed window:
/// a verified but long-expired decision at year 2099 as the first call sets no mark.
#[test]
fn first_call_outside_the_signed_window_sets_no_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    let r = case_at("old", T0 - 10, T0 + HOUR, 4_070_908_800_000).run(&env, &pep);
    refused_with(&env, r, Code::Expired);
    assert_eq!(pep.high_water(), None);
    assert!(
        case_at("t1", T0 - 10, T0 + HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    assert_eq!(pep.high_water(), Some(T0));
}

/// The intent entry records the settled time: a `now` behind the mark is written as the mark.
#[test]
fn intent_records_the_settled_time() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    assert!(
        case_at("t1", T0 - HOUR, T0 + HOUR, T0 - 1_000)
            .run(&env, &pep)
            .is_ok()
    );
    let intent = env
        .audit
        .texts()
        .into_iter()
        .rfind(|t| t.contains(r#""kind":"intent""#))
        .unwrap();
    assert!(
        intent.contains(&format!(r#""now_unix_ms":{T0}"#)),
        "{intent}"
    );
}
