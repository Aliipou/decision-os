//! Red team E13 (PR #11, attacked at df2aa70): the bounded clock step.
//! Every test here FAILS on df2aa70; each one is a finding in findings/e13-redteam.md.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_pep::{Code, MonotonicClock};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const SKEW: i64 = 300_000;
const T0: i64 = 1_800_000_000_000;
const YEAR_2099_MS: i64 = 4_070_908_800_000;
const HOUR: i64 = 3_600_000;

struct FakeMono(AtomicU64);
impl FakeMono {
    fn new() -> FakeMono {
        FakeMono(AtomicU64::new(1_000_000))
    }
    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
    fn set(&self, v: u64) {
        self.0.store(v, Ordering::SeqCst);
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

/// A request with no valid decision at all: refused malformed_decision.
fn garbage_at(now: i64) -> Case {
    Case::new().bytes(b"not a decision").now(now)
}

/// RT-E13-01 (S2). Slow creep: the bound is per call, and the clock is read before the
/// decision is even parsed. Twelve requests carrying no decision, each `+max_skew` with no
/// monotonic time between them, push the high-water mark an hour ahead; a valid
/// 30-minute decision presented at the real time is then refused as expired.
#[test]
fn rt_e13_01_unauthenticated_creep_cannot_walk_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    for k in 1..=12 {
        let r = garbage_at(T0 + k * SKEW).run(&env, &pep);
        refused_with(&env, r, Code::MalformedDecision);
    }
    let mark = pep.high_water().unwrap();
    assert!(
        mark <= T0 + SKEW,
        "requests without a valid decision moved the mark {} ms ahead (> max skew {SKEW})",
        mark - T0
    );
    let r = case_at("t1", T0 - 10, T0 + 30 * 60_000, T0).run(&env, &pep);
    assert!(
        r.is_ok(),
        "valid decision refused after creep: {:?}",
        r.err().map(|e| e.code)
    );
}

/// RT-E13-02 (S2). The first call is unbounded and unauthenticated: one request with no
/// decision at year 2099 as the first call sets the mark, and every real token is expired
/// for the life of the process.
#[test]
fn rt_e13_02_unauthenticated_first_call_cannot_set_the_mark() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    let r = garbage_at(YEAR_2099_MS).run(&env, &pep);
    refused_with(&env, r, Code::MalformedDecision);
    assert_eq!(
        pep.high_water(),
        None,
        "a request without a valid decision set the high-water mark"
    );
    let r = case_at("t1", T0 - 10, T0 + HOUR, T0).run(&env, &pep);
    assert!(
        r.is_ok(),
        "valid decision refused: {:?}",
        r.err().map(|e| e.code)
    );
}

/// RT-E13-03 (S2). Permanent lockout after one legitimate forward step larger than the
/// skew (host suspend with a monotonic source that stops in sleep, an NTP correction, a VM
/// resume). A refused jump never moves the anchor, and afterwards wall and monotonic time
/// advance together, so the gap never closes: the design's "until the wall clock is back
/// within the bound" never happens. An hour of honest calls is all `clock_jump`.
#[test]
fn rt_e13_03_one_long_suspend_does_not_lock_the_pep_forever() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + 24 * HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    // Suspend: wall time moves 10 minutes, the monotonic source does not.
    let mut wall = T0 + 10 * 60_000;
    let mut ok = 0;
    for i in 0..60 {
        mono.advance(60_000);
        wall += 60_000;
        let r = case_at(&format!("t{}", i + 1), T0 - 10, T0 + 24 * HOUR, wall).run(&env, &pep);
        if r.is_ok() {
            ok += 1;
        }
    }
    assert!(
        ok > 0,
        "after one 10-minute suspend, 60 honest calls over the next hour were all refused"
    );
}

/// RT-E13-04 (S3). One bad reading from the caller-supplied monotonic source (a glitch to
/// u64::MAX, a counter from another origin) is kept forever by `mono.max(a.mono)`: elapsed
/// is then 0 for every later call, so ten honest minutes later the PEP refuses everything.
/// "The bound only gets tighter" means a permanent lockout.
#[test]
fn rt_e13_04_one_bad_monotonic_reading_does_not_lock_the_pep() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    mono.set(u64::MAX);
    assert!(
        case_at("t1", T0 - 10, T0 + HOUR, T0 + 1_000)
            .run(&env, &pep)
            .is_ok()
    );
    mono.set(1_000_000 + 1_000);
    mono.advance(10 * 60_000);
    let r = case_at("t2", T0 - 10, T0 + HOUR, T0 + 1_000 + 10 * 60_000).run(&env, &pep);
    assert!(
        r.is_ok(),
        "honest call refused: {:?}",
        r.err().map(|e| e.code)
    );
}

/// A caller-supplied source that panics.
struct PanickingMono(AtomicBool);
impl MonotonicClock for PanickingMono {
    fn now_ms(&self) -> u64 {
        if self.0.load(Ordering::SeqCst) {
            panic!("monotonic source failed");
        }
        0
    }
}

/// RT-E13-05 (S3). The caller's `MonotonicClock` runs inside `execute` outside the
/// catch_unwind that guards the effect: a panicking source unwinds through the PEP with no
/// refusal and no audit entry (every call writes an entry; every error is a refusal).
#[test]
fn rt_e13_05_panicking_monotonic_source_is_a_refusal_with_an_audit_entry() {
    let env = Env::new();
    let mono = PanickingMono(AtomicBool::new(false));
    let pep = env.pep_with(&mono, SKEW);
    assert!(
        case_at("t0", T0 - 10, T0 + HOUR, T0)
            .run(&env, &pep)
            .is_ok()
    );
    let before = env.audit.texts().len();
    mono.0.store(true, Ordering::SeqCst);
    let r = catch_unwind(AssertUnwindSafe(|| {
        case_at("t1", T0 - 10, T0 + HOUR, T0 + 1).run(&env, &pep)
    }));
    assert!(r.is_ok(), "execute panicked instead of refusing");
    assert!(matches!(r, Ok(Err(_))), "a failed clock source must refuse");
    assert_eq!(
        env.audit.texts().len(),
        before + 1,
        "the refusal must be audited"
    );
    assert_eq!(env.effect_count(), 1);
}

/// RT-E13-06 (S3). `with_max_skew` takes `self` by value but nothing stops a caller using
/// it after `execute`: it resets the high-water mark, and a backwards `now` then revives a
/// token the same PEP already refused as expired.
#[test]
fn rt_e13_06_with_max_skew_after_execute_cannot_revive_an_expired_token() {
    let env = Env::new();
    let mono = FakeMono::new();
    let pep = env.pep_with(&mono, SKEW);
    let expires = T0 + 1_000;
    let r = case_at("t1", T0 - 10, expires, expires + 1).run(&env, &pep);
    refused_with(&env, r, Code::Expired);
    let pep = pep.with_max_skew(SKEW);
    let r = case_at("t1", T0 - 10, expires, expires - 1).run(&env, &pep);
    assert!(
        r.is_err(),
        "expired token executed after the mark was reset"
    );
    assert_eq!(env.effect_count(), 0);
}
